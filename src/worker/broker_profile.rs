use serde::{de, Deserialize, Deserializer};
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::fmt;
use std::path::Path;

// serde_json::Value alone silently replaces earlier members of an object.
// Refuse duplicate keys throughout the submitted policy before comparing it.
struct UniqueJson(Value);

impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(JsonVisitor).map(Self)
    }
}

struct JsonVisitor;

impl<'de> de::Visitor<'de> for JsonVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("JSON without duplicate object keys")
    }

    fn visit_map<M: de::MapAccess<'de>>(self, mut input: M) -> Result<Value, M::Error> {
        let mut object = Map::new();
        while let Some(key) = input.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(de::Error::custom(format!("duplicate object key {key:?}")));
            }
            let UniqueJson(value) = input.next_value()?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }

    fn visit_seq<S: de::SeqAccess<'de>>(self, mut input: S) -> Result<Value, S::Error> {
        let mut array = Vec::new();
        while let Some(UniqueJson(value)) = input.next_element()? {
            array.push(value);
        }
        Ok(Value::Array(array))
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
}

fn read_access(
    submitted: &Value,
    trusted: &Value,
    field: &str,
    provider: &str,
) -> Result<(), String> {
    let paths = submitted
        .as_array()
        .ok_or_else(|| format!("{provider} profile {field} must be an array of absolute paths"))?;
    let allowed = trusted
        .as_array()
        .ok_or_else(|| format!("invalid built-in {provider} profile {field}"))?;
    let mut seen = HashSet::new();
    for value in paths {
        let path = value
            .as_str()
            .filter(|path| Path::new(path).is_absolute())
            .ok_or_else(|| format!("{provider} profile {field} must contain absolute paths"))?;
        if !allowed.contains(value) {
            return Err(format!("{provider} profile {field} disallows {path:?}"));
        }
        if !seen.insert(path) {
            return Err(format!("{provider} profile {field} repeats {path:?}"));
        }
    }
    Ok(())
}

fn compare(submitted: &Value, trusted: &Value, field: &str, provider: &str) -> Result<(), String> {
    match (submitted, trusted) {
        (Value::Object(submitted), Value::Object(trusted)) => {
            for (key, value) in submitted {
                let name = if field.is_empty() {
                    key.clone()
                } else {
                    format!("{field}.{key}")
                };
                let expected = trusted
                    .get(key)
                    .ok_or_else(|| format!("{provider} profile {name} is unsupported"))?;
                match (field, key.as_str()) {
                    ("filesystem", "read" | "read_file") => {
                        read_access(value, expected, &name, provider)?
                    }
                    _ => compare(value, expected, &name, provider)?,
                }
            }
            for key in trusted.keys() {
                if !submitted.contains_key(key) {
                    let name = if field.is_empty() {
                        key.clone()
                    } else {
                        format!("{field}.{key}")
                    };
                    return Err(format!("{provider} profile requires {name}"));
                }
            }
            Ok(())
        }
        _ if submitted == trusted => Ok(()),
        _ if field.is_empty() => Err(format!("{provider} profile must be a JSON object")),
        _ => Err(format!(
            "{provider} profile {field} must match the worker policy"
        )),
    }
}

pub(super) fn admit(
    text: &str,
    limits: &str,
    limit: usize,
    provider: &str,
) -> Result<String, String> {
    if text.len() > limit {
        return Err(format!("{provider} profile exceeds {limit} bytes"));
    }
    let UniqueJson(submitted) = serde_json::from_str(text)
        .map_err(|error| format!("invalid {provider} profile: {error}"))?;
    let UniqueJson(trusted) = serde_json::from_str(limits)
        .map_err(|error| format!("invalid built-in {provider} profile: {error}"))?;
    compare(&submitted, &trusted, "", provider)?;
    crate::digest(text.as_bytes())
}
