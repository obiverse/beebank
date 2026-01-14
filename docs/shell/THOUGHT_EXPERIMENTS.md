# Thought Experiments

**Version**: 0.1.0
**Status**: Vision Document
**Companion to**: [GREY_PAPER.md](./GREY_PAPER.md)

> "Like Einstein's gedankenexperiments, we derive universal truths from imagined applications."

---

## Purpose

This document demonstrates that **Shell is sufficient for general-purpose computing**. We present four real-world applications — each built entirely with paths and scrolls — proving the thesis:

> Any application that persists and queries data can be expressed through Shell's five verbs operating on a schema of paths.

No databases. No ORMs. No query languages. Just:
- `$` — paths to data
- `get`, `put`, `all`, `on`, `drop` — operations on paths
- Schema — the shape of paths

---

## Experiment 1: Contacts (Mobile Address Book)

### The Challenge

A mobile address book must:
- Store contacts with multiple phone numbers, emails, addresses
- Search by name, phone, or email
- Group contacts
- Sync across devices
- Export to vCard

### Schema

```typescript
const schema = {
  contacts: collection({
    data: scroll<Contact>({
      validate: ContactSchema,
      read: 'owner',
      write: 'owner',
    }),
  }),

  groups: collection({
    meta: scroll<GroupMeta>({ write: 'owner' }),
    members: set<ContactId>({ write: 'owner' }),
  }),

  search: {
    byName: collection({
      refs: set<ContactId>(),
    }),
    byPhone: collection({
      refs: set<ContactId>(),
    }),
    byEmail: collection({
      refs: set<ContactId>(),
    }),
  },

  sync: {
    lastSync: scroll<Timestamp>(),
    pending: collection({
      change: scroll<ChangeRecord>(),
    }),
  },
};

interface Contact {
  id: string;
  firstName: string;
  lastName: string;
  phones: { type: string; number: string }[];
  emails: { type: string; address: string }[];
  addresses: { type: string; street: string; city: string; country: string }[];
  birthday?: string;
  notes?: string;
  photo?: string;  // base64 or path reference
}
```

### Operations

```typescript
// Initialize
const shell = await Shell.init({ app: 'contacts', schema });

// ═══════════════════════════════════════════════════════════════════════════
// CREATE CONTACT
// ═══════════════════════════════════════════════════════════════════════════
async function createContact(contact: Contact): Promise<void> {
  const id = contact.id || uuid();

  // Write contact
  await shell.put($.contacts(id).data, { ...contact, id });

  // Index for search
  const nameKey = `${contact.lastName}_${contact.firstName}`.toLowerCase();
  await shell.put($.search.byName(nameKey).refs, id);

  for (const phone of contact.phones) {
    const normalized = normalizePhone(phone.number);
    await shell.put($.search.byPhone(normalized).refs, id);
  }

  for (const email of contact.emails) {
    const normalized = email.address.toLowerCase();
    await shell.put($.search.byEmail(normalized).refs, id);
  }
}

// ═══════════════════════════════════════════════════════════════════════════
// SEARCH
// ═══════════════════════════════════════════════════════════════════════════
async function searchByName(query: string): Promise<Contact[]> {
  const keys = await shell.all($.search.byName);
  const matching = keys.filter(k => k.includes(query.toLowerCase()));

  const contacts: Contact[] = [];
  for (const key of matching) {
    const ids = await shell.all($.search.byName(key).refs);
    for (const id of ids) {
      const contact = await shell.get($.contacts(id).data);
      if (contact) contacts.push(contact);
    }
  }

  return contacts;
}

// ═══════════════════════════════════════════════════════════════════════════
// GROUPS
// ═══════════════════════════════════════════════════════════════════════════
async function createGroup(name: string): Promise<string> {
  const id = uuid();
  await shell.put($.groups(id).meta, { id, name, createdAt: Date.now() });
  return id;
}

async function addToGroup(groupId: string, contactId: string): Promise<void> {
  await shell.put($.groups(groupId).members, contactId);
}

async function getGroupMembers(groupId: string): Promise<Contact[]> {
  const memberIds = await shell.all($.groups(groupId).members);
  const contacts: Contact[] = [];
  for (const id of memberIds) {
    const contact = await shell.get($.contacts(id).data);
    if (contact) contacts.push(contact);
  }
  return contacts;
}

// ═══════════════════════════════════════════════════════════════════════════
// REACTIVE UI
// ═══════════════════════════════════════════════════════════════════════════
// Contact list auto-updates
shell.on($.contacts.$all.data).subscribe(contact => {
  if (contact) {
    ui.updateContactCard(contact);
  }
});

// Group membership changes
shell.on($.groups(currentGroupId).members.$all).subscribe(() => {
  refreshGroupView();
});
```

### Key Insight

**Search is just paths.** Instead of SQL `WHERE` clauses, we build inverted indices as paths:

```
/search/byName/smith_john/refs/contact-123 = true
/search/byPhone/5551234567/refs/contact-123 = true
```

Querying becomes listing paths that match a prefix. The application maintains indices on write — exactly like a database, but explicit in the data model.

---

## Experiment 2: Journals (Personal Diary)

### The Challenge

A journaling app must:
- Store daily entries with rich text
- Support tags and mood tracking
- Full-text search
- End-to-end encryption (private thoughts!)
- Streak tracking and statistics

### Schema

```typescript
const schema = {
  // Entries by date (YYYY/MM/DD structure for easy date queries)
  entries: collection({        // year
    months: collection({       // month
      days: collection({       // day
        entry: scroll<JournalEntry>({
          sealed: true,        // Encrypted!
          write: 'owner',
        }),
      }),
    }),
  }),

  // Tag index
  tags: collection({
    entries: set<EntryPath>(),
  }),

  // Mood tracking
  moods: collection({          // date
    mood: scroll<MoodRecord>({ sealed: true }),
  }),

  // Statistics (computed, not sealed)
  stats: {
    currentStreak: scroll<number>(),
    longestStreak: scroll<number>(),
    totalEntries: scroll<number>(),
    wordCount: scroll<number>(),
    moodAverage: scroll<number>(),
  },

  // Full-text search tokens
  search: collection({         // token
    entries: set<EntryPath>(),
  }),
};

interface JournalEntry {
  date: string;              // YYYY-MM-DD
  title?: string;
  content: string;           // Markdown
  tags: string[];
  mood?: 1 | 2 | 3 | 4 | 5;
  wordCount: number;
  createdAt: number;
  updatedAt: number;
}
```

### Operations

```typescript
const shell = await Shell.init({
  app: 'journal',
  schema,
  masterKey: await deriveKeyFromPassphrase(userPassphrase),
});

// ═══════════════════════════════════════════════════════════════════════════
// WRITE ENTRY
// ═══════════════════════════════════════════════════════════════════════════
async function writeEntry(date: string, content: string, tags: string[]): Promise<void> {
  const [year, month, day] = date.split('-');
  const wordCount = content.split(/\s+/).length;

  const entry: JournalEntry = {
    date,
    content,
    tags,
    wordCount,
    createdAt: Date.now(),
    updatedAt: Date.now(),
  };

  // Write entry (automatically encrypted due to sealed: true)
  await shell.put($.entries(year).months(month).days(day).entry, entry);

  // Index tags
  for (const tag of tags) {
    const entryPath = `${year}/${month}/${day}`;
    await shell.put($.tags(tag.toLowerCase()).entries, entryPath);
  }

  // Index for full-text search
  const tokens = tokenize(content);
  for (const token of tokens) {
    const entryPath = `${year}/${month}/${day}`;
    await shell.put($.search(token).entries, entryPath);
  }

  // Update stats
  await updateStats(wordCount);
}

// ═══════════════════════════════════════════════════════════════════════════
// DATE RANGE QUERIES
// ═══════════════════════════════════════════════════════════════════════════
async function getEntriesForMonth(year: string, month: string): Promise<JournalEntry[]> {
  const days = await shell.all($.entries(year).months(month).days);
  const entries: JournalEntry[] = [];

  for (const day of days) {
    const entry = await shell.get($.entries(year).months(month).days(day).entry);
    if (entry) entries.push(entry);
  }

  return entries.sort((a, b) => a.date.localeCompare(b.date));
}

async function getEntriesByTag(tag: string): Promise<JournalEntry[]> {
  const paths = await shell.all($.tags(tag.toLowerCase()).entries);
  const entries: JournalEntry[] = [];

  for (const path of paths) {
    const [year, month, day] = path.split('/');
    const entry = await shell.get($.entries(year).months(month).days(day).entry);
    if (entry) entries.push(entry);
  }

  return entries;
}

// ═══════════════════════════════════════════════════════════════════════════
// STREAK CALCULATION
// ═══════════════════════════════════════════════════════════════════════════
async function calculateStreak(): Promise<number> {
  let streak = 0;
  let date = new Date();

  while (true) {
    const [year, month, day] = [
      date.getFullYear().toString(),
      (date.getMonth() + 1).toString().padStart(2, '0'),
      date.getDate().toString().padStart(2, '0'),
    ];

    const entry = await shell.get($.entries(year).months(month).days(day).entry);
    if (!entry) break;

    streak++;
    date.setDate(date.getDate() - 1);
  }

  return streak;
}

// ═══════════════════════════════════════════════════════════════════════════
// REACTIVE CALENDAR VIEW
// ═══════════════════════════════════════════════════════════════════════════
// Watch current month for changes
shell.on($.entries(currentYear).months(currentMonth).$deep).subscribe(() => {
  refreshCalendar();
});

// Stats update
shell.on($.stats.$deep).subscribe(() => {
  refreshStatsWidget();
});
```

### Key Insight

**Hierarchical paths ARE date queries.** The path structure `/entries/2024/01/15/entry` naturally supports:
- Get single day: `$.entries('2024').months('01').days('15').entry`
- List days in month: `shell.all($.entries('2024').months('01').days)`
- List months in year: `shell.all($.entries('2024').months)`

No SQL `BETWEEN` clauses. The path hierarchy IS the temporal index.

And critically: **encryption is transparent**. The `sealed: true` flag means entries are encrypted at rest. The application code never sees encryption — Shell handles it.

---

## Experiment 3: Healthcare CMS (Provider Portal)

### The Challenge

A healthcare CMS must:
- Store patient records with HIPAA-grade encryption
- Role-based access (doctors, nurses, admin, billing)
- Audit logging for compliance
- Appointment scheduling
- Prescription management
- Multi-facility support

### Schema

```typescript
const schema = {
  // Facilities
  facilities: collection({
    info: scroll<Facility>({ write: { role: 'admin' } }),

    // Patients at this facility
    patients: collection({
      demographics: scroll<Demographics>({
        sealed: true,
        read: { role: 'clinical' },
        write: { role: 'clinical' },
      }),

      insurance: scroll<Insurance>({
        sealed: true,
        read: { role: 'billing' },
        write: { role: 'billing' },
      }),

      // Medical records (highly sensitive)
      records: collection({
        encounter: scroll<Encounter>({
          sealed: true,
          read: { check: canAccessPatientRecord },
          write: { role: 'provider' },
        }),
      }),

      // Prescriptions
      prescriptions: collection({
        rx: scroll<Prescription>({
          sealed: true,
          read: { role: 'clinical' },
          write: { role: 'provider' },
        }),
      }),

      // Appointments
      appointments: collection({
        appt: scroll<Appointment>({
          read: { role: 'scheduling' },
          write: { role: 'scheduling' },
        }),
      }),
    }),

    // Staff at this facility
    staff: collection({
      profile: scroll<StaffProfile>({ write: { role: 'admin' } }),
      roles: set<Role>({ write: { role: 'admin' } }),
    }),
  }),

  // Audit log (append-only by design)
  audit: collection({           // facility
    logs: collection({          // date
      entries: collection({     // timestamp
        log: scroll<AuditEntry>({
          write: { check: () => false },  // System-only writes
        }),
      }),
    }),
  }),

  // Scheduling slots
  schedule: collection({        // facility
    dates: collection({         // date
      slots: collection({       // time
        slot: scroll<ScheduleSlot>({
          write: { role: 'scheduling' },
        }),
      }),
    }),
  }),
};

// Custom permission check
function canAccessPatientRecord(ctx: PermissionContext): boolean {
  // Provider must be assigned to patient OR be attending
  const [, facilityId, , patientId] = ctx.path.split('/');
  const staff = getStaffRecord(ctx.identity.id);

  return (
    staff.assignedPatients.includes(patientId) ||
    staff.role === 'attending'
  );
}
```

### Operations

```typescript
const shell = await Shell.init({
  app: 'healthcare-cms',
  schema,
  masterKey: await loadHSMKey(),  // Hardware Security Module
  identity: () => getCurrentSession(),
});

// ═══════════════════════════════════════════════════════════════════════════
// PATIENT REGISTRATION
// ═══════════════════════════════════════════════════════════════════════════
async function registerPatient(
  facilityId: string,
  demographics: Demographics,
  insurance: Insurance
): Promise<string> {
  const patientId = generateMRN();  // Medical Record Number

  await shell.put(
    $.facilities(facilityId).patients(patientId).demographics,
    demographics
  );

  await shell.put(
    $.facilities(facilityId).patients(patientId).insurance,
    insurance
  );

  await logAudit(facilityId, 'PATIENT_REGISTERED', { patientId });

  return patientId;
}

// ═══════════════════════════════════════════════════════════════════════════
// ENCOUNTER DOCUMENTATION
// ═══════════════════════════════════════════════════════════════════════════
async function createEncounter(
  facilityId: string,
  patientId: string,
  encounter: Omit<Encounter, 'id' | 'timestamp'>
): Promise<string> {
  const encounterId = uuid();

  await shell.put(
    $.facilities(facilityId).patients(patientId).records(encounterId).encounter,
    {
      ...encounter,
      id: encounterId,
      timestamp: Date.now(),
      provider: getCurrentIdentity().id,
    }
  );

  await logAudit(facilityId, 'ENCOUNTER_CREATED', {
    patientId,
    encounterId,
    type: encounter.type,
  });

  return encounterId;
}

// ═══════════════════════════════════════════════════════════════════════════
// PRESCRIPTION (WITH DEA COMPLIANCE)
// ═══════════════════════════════════════════════════════════════════════════
async function prescribe(
  facilityId: string,
  patientId: string,
  rx: PrescriptionInput
): Promise<string> {
  const rxId = uuid();
  const provider = getCurrentIdentity();

  // Verify prescriber authority
  const staff = await shell.get($.facilities(facilityId).staff(provider.id).profile);
  if (!staff.deaNumber && isControlledSubstance(rx.medication)) {
    throw new Error('Provider lacks DEA authority for controlled substances');
  }

  await shell.put(
    $.facilities(facilityId).patients(patientId).prescriptions(rxId).rx,
    {
      ...rx,
      id: rxId,
      prescriber: provider.id,
      deaNumber: staff.deaNumber,
      timestamp: Date.now(),
      status: 'active',
    }
  );

  await logAudit(facilityId, 'PRESCRIPTION_CREATED', {
    patientId,
    rxId,
    medication: rx.medication,
    controlled: isControlledSubstance(rx.medication),
  });

  return rxId;
}

// ═══════════════════════════════════════════════════════════════════════════
// AUDIT LOGGING (TAMPER-EVIDENT)
// ═══════════════════════════════════════════════════════════════════════════
async function logAudit(
  facilityId: string,
  action: string,
  details: Record<string, unknown>
): Promise<void> {
  const now = new Date();
  const date = now.toISOString().split('T')[0];
  const timestamp = now.getTime().toString();

  // Audit entries are write-once, never modified
  // The path includes timestamp ensuring uniqueness
  await shell.put(
    $.audit(facilityId).logs(date).entries(timestamp).log,
    {
      action,
      details,
      timestamp: now.getTime(),
      actor: getCurrentIdentity().id,
      ip: getClientIP(),
      userAgent: getUserAgent(),
    }
  );
}

// ═══════════════════════════════════════════════════════════════════════════
// SCHEDULE MANAGEMENT
// ═══════════════════════════════════════════════════════════════════════════
async function getAvailableSlots(
  facilityId: string,
  date: string,
  providerId?: string
): Promise<ScheduleSlot[]> {
  const times = await shell.all($.schedule(facilityId).dates(date).slots);
  const slots: ScheduleSlot[] = [];

  for (const time of times) {
    const slot = await shell.get($.schedule(facilityId).dates(date).slots(time).slot);
    if (slot && slot.status === 'available') {
      if (!providerId || slot.providerId === providerId) {
        slots.push(slot);
      }
    }
  }

  return slots;
}

// ═══════════════════════════════════════════════════════════════════════════
// REACTIVE NURSING STATION
// ═══════════════════════════════════════════════════════════════════════════
// Watch all patients in unit
shell.on($.facilities(facilityId).patients.$all.$deep).subscribe(change => {
  // Update dashboard when any patient data changes
  refreshNursingDashboard();
});

// Watch appointment changes
shell.on($.schedule(facilityId).dates(today).$deep).subscribe(() => {
  refreshTodaySchedule();
});
```

### Key Insight

**HIPAA compliance is path permissions + sealed scrolls.** The schema encodes:
- Who can access what (role-based permissions on paths)
- What must be encrypted (sealed: true)
- Audit requirements (audit log as append-only paths)

No special "HIPAA mode". The same Shell primitives compose into compliant systems. The schema IS the security policy.

Multi-tenancy (facilities) is just another path segment. No database schemas or tenant isolation code.

---

## Experiment 4: Crypto Wallet (Self-Custody)

### The Challenge

A self-custody crypto wallet must:
- Store private keys with maximum security
- Support multiple chains (Bitcoin, Ethereum, etc.)
- Transaction history
- Address book
- Multi-signature support
- Recovery phrase management

### Schema

```typescript
const schema = {
  // Wallet identity (root of trust)
  identity: {
    // Encrypted seed phrase - NEVER leaves device unencrypted
    seed: scroll<EncryptedSeed>({
      sealed: true,
      read: 'owner',
      write: 'owner',
    }),

    // Derived master keys per chain
    keys: collection({           // chainId
      master: scroll<EncryptedKey>({
        sealed: true,
        read: 'owner',
        write: 'owner',
      }),
    }),
  },

  // Accounts (derived from master keys)
  accounts: collection({         // accountId
    meta: scroll<AccountMeta>({ write: 'owner' }),

    // Per-chain addresses
    chains: collection({         // chainId
      addresses: collection({    // derivation index
        address: scroll<AddressInfo>({
          sealed: true,
          write: 'owner',
        }),
      }),
    }),
  }),

  // Transaction history
  transactions: collection({     // chainId
    history: collection({        // txHash
      tx: scroll<Transaction>({
        read: 'owner',
        write: 'owner',
      }),
    }),
    pending: collection({        // txHash
      tx: scroll<PendingTx>({
        read: 'owner',
        write: 'owner',
      }),
    }),
  }),

  // Address book
  contacts: collection({
    entry: scroll<WalletContact>({
      write: 'owner',
    }),
  }),

  // Multi-sig vaults
  vaults: collection({           // vaultId
    config: scroll<VaultConfig>({
      sealed: true,
      write: 'owner',
    }),
    signers: set<SignerId>({
      write: 'owner',
    }),
    proposals: collection({      // proposalId
      proposal: scroll<TxProposal>({
        sealed: true,
        write: 'owner',
      }),
      signatures: collection({   // signerId
        sig: scroll<Signature>({
          sealed: true,
          write: 'owner',
        }),
      }),
    }),
  }),

  // Settings
  settings: {
    defaultChain: scroll<ChainId>(),
    currency: scroll<CurrencyCode>(),
    notifications: scroll<NotificationPrefs>(),
  },

  // Cached chain data (not sealed - public info)
  cache: {
    prices: collection({         // symbol
      price: scroll<PriceData>(),
    }),
    balances: collection({       // address
      balance: scroll<BalanceData>(),
    }),
  },
};

interface EncryptedSeed {
  ciphertext: Uint8Array;
  salt: Uint8Array;
  // Never stored: plaintext phrase
}

interface EncryptedKey {
  chainId: string;
  ciphertext: Uint8Array;
  derivationPath: string;
}

interface Transaction {
  hash: string;
  chainId: string;
  from: string;
  to: string;
  value: string;
  fee: string;
  timestamp: number;
  status: 'confirmed' | 'failed';
  blockNumber: number;
}
```

### Operations

```typescript
const shell = await Shell.init({
  app: 'wallet',
  schema,
  // Master key derived from user PIN/biometric
  masterKey: await deriveMasterKey(userAuth),
  identity: () => ({ id: walletId, role: 'owner' }),
});

// ═══════════════════════════════════════════════════════════════════════════
// WALLET INITIALIZATION
// ═══════════════════════════════════════════════════════════════════════════
async function initializeWallet(mnemonic: string, passphrase?: string): Promise<void> {
  // Validate mnemonic
  if (!validateMnemonic(mnemonic)) {
    throw new Error('Invalid recovery phrase');
  }

  // Encrypt and store seed
  const encryptedSeed = await encryptSeed(mnemonic, passphrase);
  await shell.put($.identity.seed, encryptedSeed);

  // Derive and store master keys for supported chains
  for (const chain of SUPPORTED_CHAINS) {
    const masterKey = deriveMasterKey(mnemonic, chain.derivationPath);
    const encryptedKey = await encryptKey(masterKey, chain.id);
    await shell.put($.identity.keys(chain.id).master, encryptedKey);
  }

  // Create default account
  await createAccount('Main Account');
}

// ═══════════════════════════════════════════════════════════════════════════
// ADDRESS DERIVATION
// ═══════════════════════════════════════════════════════════════════════════
async function deriveNewAddress(
  accountId: string,
  chainId: string
): Promise<string> {
  // Get existing addresses to determine next index
  const existing = await shell.all(
    $.accounts(accountId).chains(chainId).addresses
  );
  const nextIndex = existing.length;

  // Get master key
  const encryptedMaster = await shell.get($.identity.keys(chainId).master);
  const masterKey = await decryptKey(encryptedMaster);

  // Derive address
  const derived = deriveAddress(masterKey, chainId, nextIndex);

  // Store
  await shell.put(
    $.accounts(accountId).chains(chainId).addresses(nextIndex.toString()).address,
    {
      address: derived.address,
      publicKey: derived.publicKey,
      derivationIndex: nextIndex,
      // Private key stays in memory only - never stored
    }
  );

  return derived.address;
}

// ═══════════════════════════════════════════════════════════════════════════
// TRANSACTION SIGNING
// ═══════════════════════════════════════════════════════════════════════════
async function signTransaction(
  accountId: string,
  chainId: string,
  tx: UnsignedTransaction
): Promise<SignedTransaction> {
  // Find address that owns the "from" address
  const addresses = await shell.all(
    $.accounts(accountId).chains(chainId).addresses
  );

  let signingKey: PrivateKey | null = null;

  for (const idx of addresses) {
    const info = await shell.get(
      $.accounts(accountId).chains(chainId).addresses(idx).address
    );
    if (info?.address === tx.from) {
      // Derive private key for signing
      const encryptedMaster = await shell.get($.identity.keys(chainId).master);
      const masterKey = await decryptKey(encryptedMaster);
      signingKey = derivePrivateKey(masterKey, parseInt(idx));
      break;
    }
  }

  if (!signingKey) {
    throw new Error('Address not found in this account');
  }

  // Sign
  const signed = signWithKey(tx, signingKey, chainId);

  // Track as pending
  await shell.put(
    $.transactions(chainId).pending(signed.hash).tx,
    {
      ...tx,
      hash: signed.hash,
      signature: signed.signature,
      timestamp: Date.now(),
      status: 'pending',
    }
  );

  // Clear key from memory
  signingKey.destroy();

  return signed;
}

// ═══════════════════════════════════════════════════════════════════════════
// MULTI-SIG PROPOSALS
// ═══════════════════════════════════════════════════════════════════════════
async function createProposal(
  vaultId: string,
  tx: UnsignedTransaction
): Promise<string> {
  const proposalId = uuid();

  await shell.put($.vaults(vaultId).proposals(proposalId).proposal, {
    id: proposalId,
    transaction: tx,
    createdAt: Date.now(),
    createdBy: getCurrentIdentity().id,
    status: 'pending',
  });

  return proposalId;
}

async function signProposal(
  vaultId: string,
  proposalId: string,
  signature: Signature
): Promise<void> {
  const signerId = getCurrentIdentity().id;

  await shell.put(
    $.vaults(vaultId).proposals(proposalId).signatures(signerId).sig,
    {
      signerId,
      signature: signature.bytes,
      timestamp: Date.now(),
    }
  );

  // Check if threshold reached
  const config = await shell.get($.vaults(vaultId).config);
  const sigs = await shell.all($.vaults(vaultId).proposals(proposalId).signatures);

  if (sigs.length >= config.threshold) {
    await executeMultisigTx(vaultId, proposalId);
  }
}

// ═══════════════════════════════════════════════════════════════════════════
// REACTIVE BALANCE UPDATES
// ═══════════════════════════════════════════════════════════════════════════
// Watch for new transactions
shell.on($.transactions.$all.history.$all.tx).subscribe(tx => {
  if (tx) {
    notifyTransaction(tx);
    refreshBalance(tx.from);
    refreshBalance(tx.to);
  }
});

// Watch pending tx status
shell.on($.transactions.$all.pending.$all.tx).subscribe(pending => {
  if (pending?.status === 'pending') {
    pollForConfirmation(pending.hash);
  }
});

// Watch multi-sig proposals
shell.on($.vaults.$all.proposals.$all.proposal).subscribe(proposal => {
  if (proposal) {
    notifyProposalUpdate(proposal);
  }
});
```

### Key Insight

**Private keys never touch network code.** The path hierarchy enforces:
- Seeds and keys are `sealed: true` + `owner` permission
- Transaction signing happens in memory
- Multi-sig coordination is paths, not a server

The wallet is **truly self-custody**: all sensitive data is encrypted locally with keys derived from user authentication. Shell's sealed scrolls make this natural.

Multi-sig is just:
1. Proposal at `/vaults/{id}/proposals/{pid}/proposal`
2. Signatures at `/vaults/{id}/proposals/{pid}/signatures/{signerId}/sig`
3. Count signatures, compare to threshold

No signing server. No custodian. Just paths.

---

## Synthesis: The Universal Pattern

Across all four experiments, the same patterns emerge:

### 1. Hierarchical Paths as Natural Indices

```
/contacts/{id}/data              → by-ID access
/search/byName/{name}/refs       → inverted index
/entries/{year}/{month}/{day}    → temporal hierarchy
/facilities/{id}/patients/{pid}  → multi-tenancy
/accounts/{id}/chains/{chain}    → nested collections
```

No query optimizer. No index tuning. The path structure IS the access pattern.

### 2. Schema as Security Policy

```typescript
scroll<T>({
  sealed: true,      // Encrypted at rest
  read: 'owner',     // Permission to read
  write: 'owner',    // Permission to write
})
```

Security is not an afterthought or middleware — it's in the data model.

### 3. Reactivity as Native Capability

```typescript
shell.on($.some.path.$deep).subscribe(change => { ... });
```

Every application needs real-time updates. Shell provides them universally.

### 4. Collections + Sets for Relations

```typescript
// One-to-many: user has many sessions
users: collection({ sessions: collection({ ... }) })

// Many-to-many: groups have members
groups: collection({ members: set<ContactId>() })
```

No foreign keys. No join tables. Paths encode relationships.

---

## Conclusion

These thought experiments demonstrate that Shell is not merely sufficient — it is **ideal** for data-driven applications. By reducing the interface to:

- **Paths** (addressing)
- **Scrolls** (data envelope)
- **Five verbs** (operations)
- **Schema** (structure + security)

...we eliminate entire categories of complexity:

| Eliminated | How |
|------------|-----|
| SQL/NoSQL divide | Paths are both hierarchical and relational |
| ORM impedance mismatch | Data is just JSON, paths are just strings |
| Query languages | List + filter on paths |
| Encryption layers | Sealed scrolls, transparent to app |
| Permission frameworks | Schema-declared, enforced by Shell |
| Subscription systems | `on()` is built-in |
| Multi-tenancy | Another path segment |

The applications in this document are not simplified examples. They are complete architectures. An address book, a journal, a healthcare CMS, a crypto wallet — each reduced to a schema and operations on paths.

> "Everything is a Scroll. Five operations. Frozen. Never a sixth."

---

**Document Status**: Vision
**Companion**: [GREY_PAPER.md](./GREY_PAPER.md) (implementation blueprint)
