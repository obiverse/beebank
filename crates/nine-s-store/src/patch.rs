//! RFC 6902 JSON Patch utilities.

use nine_s_core::errors::{NineSError, NineSResult};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Patch {
    pub ops: Vec<PatchOp>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum PatchOp {
    Add { path: String, value: Value },
    Remove { path: String },
    Replace { path: String, value: Value },
    Move { from: String, path: String },
    Copy { from: String, path: String },
    Test { path: String, value: Value },
}

impl Patch {
    pub fn empty() -> Self {
        Self { ops: Vec::new() }
    }

    /// Creates a patch that replaces the root value.
    pub fn replace(value: Value) -> Self {
        Self {
            ops: vec![PatchOp::Replace {
                path: "".to_string(),
                value,
            }],
        }
    }

    /// Computes a patch from old -> new using RFC 6902 ops.
    pub fn diff(old: &Value, new: &Value) -> Self {
        let mut ops = Vec::new();
        diff_value("", old, new, &mut ops);
        Self { ops }
    }

    /// Applies the patch to a value, returning the updated value.
    pub fn apply(&self, current: &Value) -> NineSResult<Value> {
        let mut target = current.clone();
        for op in &self.ops {
            apply_op(&mut target, op)?;
        }
        Ok(target)
    }

    /// Verifies that applying the patch yields the expected value.
    pub fn verify(&self, current: &Value, expected: &Value) -> NineSResult<()> {
        let next = self.apply(current)?;
        if &next == expected {
            Ok(())
        } else {
            Err(NineSError::Other("patch verification failed".into()))
        }
    }
}

fn diff_value(path: &str, old: &Value, new: &Value, ops: &mut Vec<PatchOp>) {
    if old == new {
        return;
    }

    match (old, new) {
        (Value::Object(old_map), Value::Object(new_map)) => {
            for key in old_map.keys() {
                if !new_map.contains_key(key) {
                    let path = join_path(path, key);
                    ops.push(PatchOp::Remove { path });
                }
            }
            for (key, new_value) in new_map {
                let next_path = join_path(path, key);
                if let Some(old_value) = old_map.get(key) {
                    diff_value(&next_path, old_value, new_value, ops);
                } else {
                    ops.push(PatchOp::Add {
                        path: next_path,
                        value: new_value.clone(),
                    });
                }
            }
        }
        (Value::Array(old_arr), Value::Array(new_arr)) => {
            diff_array(path, old_arr, new_arr, ops);
        }
        _ => {
            ops.push(PatchOp::Replace {
                path: path.to_string(),
                value: new.clone(),
            });
        }
    }
}

fn diff_array(path: &str, old_arr: &[Value], new_arr: &[Value], ops: &mut Vec<PatchOp>) {
    if old_arr == new_arr {
        return;
    }

    let mut prefix = 0usize;
    while prefix < old_arr.len()
        && prefix < new_arr.len()
        && old_arr[prefix] == new_arr[prefix]
    {
        prefix += 1;
    }

    let mut suffix = 0usize;
    while suffix < (old_arr.len() - prefix)
        && suffix < (new_arr.len() - prefix)
        && old_arr[old_arr.len() - 1 - suffix] == new_arr[new_arr.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let old_mid = &old_arr[prefix..old_arr.len() - suffix];
    let new_mid = &new_arr[prefix..new_arr.len() - suffix];
    let table = lcs_table(old_mid, new_mid);

    let mut i = old_mid.len();
    let mut j = new_mid.len();
    while i > 0 || j > 0 {
        if i > 0 && j > 0 && old_mid[i - 1] == new_mid[j - 1] {
            i -= 1;
            j -= 1;
            continue;
        }

        if j > 0 && (i == 0 || table[i][j - 1] >= table[i - 1][j]) {
            let idx = prefix + i;
            let child_path = join_path(path, &idx.to_string());
            ops.push(PatchOp::Add {
                path: child_path,
                value: new_mid[j - 1].clone(),
            });
            j -= 1;
        } else if i > 0 {
            let idx = prefix + i - 1;
            let child_path = join_path(path, &idx.to_string());
            ops.push(PatchOp::Remove { path: child_path });
            i -= 1;
        }
    }
}

fn lcs_table(old_arr: &[Value], new_arr: &[Value]) -> Vec<Vec<usize>> {
    let mut table = vec![vec![0usize; new_arr.len() + 1]; old_arr.len() + 1];
    for i in 1..=old_arr.len() {
        for j in 1..=new_arr.len() {
            if old_arr[i - 1] == new_arr[j - 1] {
                table[i][j] = table[i - 1][j - 1] + 1;
            } else {
                table[i][j] = table[i - 1][j].max(table[i][j - 1]);
            }
        }
    }
    table
}

fn apply_op(target: &mut Value, op: &PatchOp) -> NineSResult<()> {
    match op {
        PatchOp::Add { path, value } => add_value(target, path, value.clone()),
        PatchOp::Remove { path } => remove_value(target, path),
        PatchOp::Replace { path, value } => replace_value(target, path, value.clone()),
        PatchOp::Move { from, path } => {
            let value = get_value(target, from)?.clone();
            remove_value(target, from)?;
            add_value(target, path, value)
        }
        PatchOp::Copy { from, path } => {
            let value = get_value(target, from)?.clone();
            add_value(target, path, value)
        }
        PatchOp::Test { path, value } => {
            let current = get_value(target, path)?;
            if current == value {
                Ok(())
            } else {
                Err(NineSError::Other("test operation failed".into()))
            }
        }
    }
}

fn add_value(target: &mut Value, path: &str, value: Value) -> NineSResult<()> {
    if path.is_empty() {
        *target = value;
        return Ok(());
    }
    let tokens = parse_pointer(path)?;
    let (parent, token) = parent_and_token_mut(target, &tokens)?;
    match parent {
        Value::Object(map) => {
            map.insert(token.to_string(), value);
            Ok(())
        }
        Value::Array(arr) => {
            let idx = array_index(&token, arr.len(), true)?;
            if idx == arr.len() {
                arr.push(value);
            } else {
                arr.insert(idx, value);
            }
            Ok(())
        }
        _ => Err(NineSError::Other("add target is not container".into())),
    }
}

fn remove_value(target: &mut Value, path: &str) -> NineSResult<()> {
    if path.is_empty() {
        return Err(NineSError::Other("cannot remove root".into()));
    }
    let tokens = parse_pointer(path)?;
    let (parent, token) = parent_and_token_mut(target, &tokens)?;
    match parent {
        Value::Object(map) => {
            map.remove(&token);
            Ok(())
        }
        Value::Array(arr) => {
            let idx = array_index(&token, arr.len(), false)?;
            arr.remove(idx);
            Ok(())
        }
        _ => Err(NineSError::Other("remove target is not container".into())),
    }
}

fn replace_value(target: &mut Value, path: &str, value: Value) -> NineSResult<()> {
    if path.is_empty() {
        *target = value;
        return Ok(());
    }
    let tokens = parse_pointer(path)?;
    let (parent, token) = parent_and_token_mut(target, &tokens)?;
    match parent {
        Value::Object(map) => {
            if !map.contains_key(&token) {
                return Err(NineSError::Other("replace path does not exist".into()));
            }
            map.insert(token.to_string(), value);
            Ok(())
        }
        Value::Array(arr) => {
            let idx = array_index(&token, arr.len(), false)?;
            arr[idx] = value;
            Ok(())
        }
        _ => Err(NineSError::Other("replace target is not container".into())),
    }
}

fn get_value<'a>(target: &'a Value, path: &str) -> NineSResult<&'a Value> {
    if path.is_empty() {
        return Ok(target);
    }
    let tokens = parse_pointer(path)?;
    let mut current = target;
    for token in tokens {
        match current {
            Value::Object(map) => {
                current = map
                    .get(&token)
                    .ok_or_else(|| NineSError::Other("path not found".into()))?;
            }
            Value::Array(arr) => {
                let idx = array_index(&token, arr.len(), false)?;
                current = arr.get(idx).ok_or_else(|| NineSError::Other("path not found".into()))?;
            }
            _ => return Err(NineSError::Other("path not found".into())),
        }
    }
    Ok(current)
}

fn parent_and_token_mut<'a>(
    target: &'a mut Value,
    tokens: &[String],
) -> NineSResult<(&'a mut Value, String)> {
    if tokens.is_empty() {
        return Err(NineSError::Other("empty path".into()));
    }
    let mut current = target;
    for token in &tokens[..tokens.len() - 1] {
        match current {
            Value::Object(map) => {
                current = map
                    .get_mut(token)
                    .ok_or_else(|| NineSError::Other("path not found".into()))?;
            }
            Value::Array(arr) => {
                let idx = array_index(token, arr.len(), false)?;
                current = arr
                    .get_mut(idx)
                    .ok_or_else(|| NineSError::Other("path not found".into()))?;
            }
            _ => return Err(NineSError::Other("path not found".into())),
        }
    }
    Ok((current, tokens[tokens.len() - 1].clone()))
}

fn parse_pointer(pointer: &str) -> NineSResult<Vec<String>> {
    if pointer.is_empty() {
        return Ok(Vec::new());
    }
    if !pointer.starts_with('/') {
        return Err(NineSError::Other("pointer must start with '/'".into()));
    }
    pointer[1..]
        .split('/')
        .map(unescape_token)
        .collect()
}

fn unescape_token(token: &str) -> NineSResult<String> {
    if token.contains('~') {
        let mut out = String::new();
        let mut chars = token.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '~' {
                match chars.next() {
                    Some('0') => out.push('~'),
                    Some('1') => out.push('/'),
                    _ => return Err(NineSError::Other("invalid escape".into())),
                }
            } else {
                out.push(ch);
            }
        }
        Ok(out)
    } else {
        Ok(token.to_string())
    }
}

fn join_path(base: &str, token: &str) -> String {
    let escaped = escape_token(token);
    if base.is_empty() {
        format!("/{}", escaped)
    } else {
        format!("{}/{}", base, escaped)
    }
}

fn escape_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

fn array_index(token: &str, len: usize, allow_end: bool) -> NineSResult<usize> {
    if token == "-" {
        if allow_end {
            return Ok(len);
        }
        return Err(NineSError::Other("'-' index not allowed".into()));
    }
    let idx = token
        .parse::<usize>()
        .map_err(|_| NineSError::Other("invalid array index".into()))?;
    if allow_end {
        if idx <= len {
            Ok(idx)
        } else {
            Err(NineSError::Other("index out of bounds".into()))
        }
    } else if idx < len {
        Ok(idx)
    } else {
        Err(NineSError::Other("index out of bounds".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use proptest::prop_assert_eq;

    #[test]
    fn replace_root() {
        let patch = Patch::replace(json!({"a": 1}));
        let out = patch.apply(&json!({})).unwrap();
        assert_eq!(out["a"], 1);
    }

    #[test]
    fn add_remove_replace_object() {
        let mut patch = Patch::empty();
        patch.ops.push(PatchOp::Add {
            path: "/a".to_string(),
            value: json!(1),
        });
        patch.ops.push(PatchOp::Replace {
            path: "/a".to_string(),
            value: json!(2),
        });
        patch.ops.push(PatchOp::Remove {
            path: "/a".to_string(),
        });
        let out = patch.apply(&json!({})).unwrap();
        assert_eq!(out, json!({}));
    }

    #[test]
    fn array_ops() {
        let mut patch = Patch::empty();
        patch.ops.push(PatchOp::Add {
            path: "/items/-".to_string(),
            value: json!(1),
        });
        patch.ops.push(PatchOp::Add {
            path: "/items/0".to_string(),
            value: json!(0),
        });
        let out = patch.apply(&json!({"items": []})).unwrap();
        assert_eq!(out["items"], json!([0, 1]));
    }

    #[test]
    fn move_copy_test() {
        let mut patch = Patch::empty();
        patch.ops.push(PatchOp::Copy {
            from: "/a".to_string(),
            path: "/b".to_string(),
        });
        patch.ops.push(PatchOp::Move {
            from: "/b".to_string(),
            path: "/c".to_string(),
        });
        patch.ops.push(PatchOp::Test {
            path: "/c".to_string(),
            value: json!(1),
        });
        let out = patch.apply(&json!({"a": 1})).unwrap();
        assert_eq!(out["c"], 1);
    }

    #[test]
    fn diff_and_verify() {
        let old = json!({"a": 1, "b": {"c": 1}});
        let new = json!({"a": 2, "b": {"d": 3}});
        let patch = Patch::diff(&old, &new);
        patch.verify(&old, &new).unwrap();
    }

    #[test]
    fn array_diff_inserts_and_removes() {
        let old = json!([1, 2, 3]);
        let new = json!([1, 9, 3, 4]);
        let patch = Patch::diff(&old, &new);
        let out = patch.apply(&old).unwrap();
        assert_eq!(out, new);
    }

    proptest::proptest! {
        #[test]
        fn prop_diff_apply_roundtrip(old in json_value_strategy(), new in json_value_strategy()) {
            let patch = Patch::diff(&old, &new);
            let out = patch.apply(&old).unwrap();
            prop_assert_eq!(out, new);
        }
    }

    fn json_value_strategy() -> impl proptest::strategy::Strategy<Value = Value> {
        use proptest::prelude::*;
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            any::<i64>().prop_map(|v| Value::Number(v.into())),
            "[-_a-zA-Z0-9]{0,8}".prop_map(Value::String),
        ];
        leaf.prop_recursive(3, 64, 10, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..5).prop_map(Value::Array),
                prop::collection::btree_map("[-_a-zA-Z0-9]{0,8}", inner, 0..5)
                    .prop_map(|map| {
                        let mut obj = serde_json::Map::new();
                        for (k, v) in map {
                            obj.insert(k, v);
                        }
                        Value::Object(obj)
                    })
            ]
        })
    }
}
