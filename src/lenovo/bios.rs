// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: MIT

use super::*;

// BIOS enum spelling varies by attribute and firmware. Other strings remain exact.
pub(super) fn bios_value_eq(actual: &str, expected: &str) -> bool {
    actual == expected
        || matches!(
            (actual.parse::<EnabledDisabled>(), expected.parse::<EnabledDisabled>()),
            (Ok(actual), Ok(expected)) if actual == expected
        )
}

impl Bmc {
    pub(super) async fn set_bios_compatible(
        &self,
        mut values: HashMap<String, Value>,
    ) -> Result<(), RedfishError> {
        if values.values().any(|value| {
            value
                .as_str()
                .is_some_and(|value| value.parse::<EnabledDisabled>().is_ok())
        }) {
            let bios = self.bios().await?;
            let url = format!("Systems/{}/Bios", self.s.system_id());
            let current = jsonmap::get_object(&bios, "Attributes", &url)?;
            let registry = match bios.get("AttributeRegistry").and_then(Value::as_str) {
                Some(id) => self.bios_enum_registry(id).await?,
                None => None,
            };
            normalize_bios_values(&mut values, current, registry.as_ref())?;
        }
        let body = HashMap::from([("Attributes", values)]);
        let url = format!("Systems/{}/Bios/Pending", self.s.system_id());
        self.s.client.patch(&url, body).await.map(|_| ())
    }

    async fn bios_enum_registry(&self, id: &str) -> Result<Option<Value>, RedfishError> {
        let url = format!("Registries/{}", urlencoding::encode(id));
        let descriptor = match self.s.client.get::<Value>(&url).await {
            Ok((_, descriptor)) => descriptor,
            Err(RedfishError::HTTPErrorCode {
                status_code: StatusCode::NOT_FOUND,
                ..
            }) => {
                debug!(
                    registry = id,
                    "BIOS registry unavailable; using each attribute's current enum spelling"
                );
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        // Only fetch BMC-local registry resources; never forward credentials to an external URL.
        let uri = descriptor
            .get("Location")
            .and_then(Value::as_array)
            .and_then(|locations| {
                locations
                    .iter()
                    .filter_map(|location| location.get("Uri").and_then(Value::as_str))
                    .find_map(|uri| uri.strip_prefix("/redfish/v1/"))
            });
        let Some(uri) = uri else {
            debug!(
                registry = id,
                "No BMC-local BIOS registry; using each attribute's current enum spelling"
            );
            return Ok(None);
        };
        match self.s.client.get::<Value>(uri).await {
            Ok((_, registry)) => Ok(Some(registry)),
            Err(RedfishError::HTTPErrorCode {
                status_code: StatusCode::NOT_FOUND,
                ..
            }) => {
                debug!(registry = id, "BIOS registry resource unavailable; using each attribute's current enum spelling");
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

fn normalize_bios_values(
    values: &mut HashMap<String, Value>,
    current: &serde_json::Map<String, Value>,
    registry: Option<&Value>,
) -> Result<(), RedfishError> {
    let attributes = registry
        .and_then(|registry| registry.pointer("/RegistryEntries/Attributes"))
        .and_then(Value::as_array);
    for (key, value) in values {
        let Some(requested) = value.as_str() else {
            continue;
        };
        let Ok(target) = requested.parse::<EnabledDisabled>() else {
            continue;
        };
        let allowed = attributes
            .and_then(|attributes| {
                attributes.iter().find(|attribute| {
                    attribute.get("AttributeName").and_then(Value::as_str) == Some(key.as_str())
                })
            })
            .and_then(|attribute| attribute.get("Value"))
            .and_then(Value::as_array);
        if let Some(allowed) = allowed {
            let selected = allowed
                .iter()
                .filter_map(|entry| entry.get("ValueName").and_then(Value::as_str))
                .find(|candidate| *candidate == requested)
                .or_else(|| {
                    allowed
                        .iter()
                        .filter_map(|entry| entry.get("ValueName").and_then(Value::as_str))
                        .find(|candidate| bios_value_eq(candidate, requested))
                })
                .ok_or_else(|| {
                    RedfishError::NotSupported(format!(
                        "BIOS registry has no value equivalent to {requested} for {key}"
                    ))
                })?;
            *value = selected.into();
        } else {
            // Infer per attribute, not per machine: firmware can mix both dialects.
            let selected = match current.get(key).and_then(Value::as_str) {
                Some("Enable" | "Disable") => match target {
                    EnabledDisabled::Enabled => "Enable",
                    EnabledDisabled::Disabled => "Disable",
                },
                Some("Enabled" | "Disabled") => match target {
                    EnabledDisabled::Enabled => "Enabled",
                    EnabledDisabled::Disabled => "Disabled",
                },
                _ => continue,
            };
            *value = selected.into();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn enum_aliases_preserve_polarity_and_other_values() {
        for (actual, expected, equal) in [
            ("Enable", "Enabled", true),
            ("Enabled", "Enable", true),
            ("Disable", "Disabled", true),
            ("Disabled", "Disable", true),
            ("Enable", "Disabled", false),
            ("Disable", "Enabled", false),
            ("Auto", "Enabled", false),
            ("Shared", "Shared", true),
            ("UEFIMode", "uefimode", false),
            ("enabled", "Enabled", false),
        ] {
            assert_eq!(
                bios_value_eq(actual, expected),
                equal,
                "{actual}, {expected}"
            );
        }
        for (value, expected) in [
            ("Enable", EnabledDisabled::Enabled),
            ("Disable", EnabledDisabled::Disabled),
        ] {
            assert_eq!(value.parse::<EnabledDisabled>().unwrap(), expected);
            assert_eq!(
                serde_json::from_value::<EnabledDisabled>(json!(value)).unwrap(),
                expected
            );
            assert_eq!(
                serde_json::to_value(expected).unwrap(),
                json!(expected.to_string())
            );
        }
    }

    #[test]
    fn registry_selects_per_attribute_and_resolves_auto() {
        let registry = json!({"RegistryEntries":{"Attributes":[
            {"AttributeName":"Console", "Value":[{"ValueName":"Auto"},{"ValueName":"Enable"},{"ValueName":"Disable"}]},
            {"AttributeName":"HTTP", "Value":[{"ValueName":"Disabled"},{"ValueName":"Enabled"}]}
        ]}});
        let mut values = HashMap::from([
            ("Console".into(), json!("Enabled")),
            ("HTTP".into(), json!("Disable")),
            ("Access".into(), json!("Shared")),
            ("Count".into(), json!(5)),
        ]);
        normalize_bios_values(
            &mut values,
            json!({"Console":"Auto", "HTTP":"Disabled"})
                .as_object()
                .unwrap(),
            Some(&registry),
        )
        .unwrap();
        assert_eq!(
            values,
            HashMap::from([
                ("Console".into(), json!("Enable")),
                ("HTTP".into(), json!("Disabled")),
                ("Access".into(), json!("Shared")),
                ("Count".into(), json!(5))
            ])
        );
        assert!(normalize_bios_values(
            &mut values,
            &serde_json::Map::new(),
            Some(&json!({"RegistryEntries":{"Attributes":[
                {"AttributeName":"Console", "Value":[{"ValueName":"Auto"}]}
            ]}}))
        )
        .is_err());
    }

    #[test]
    fn missing_registry_uses_current_spelling_per_attribute() {
        let current = json!({"HTTP":"Disable", "PXE":"Enabled", "Console":"Auto"});
        let mut values = HashMap::from([
            ("HTTP".into(), json!("Enabled")),
            ("PXE".into(), json!("Disable")),
            ("Console".into(), json!("Enabled")),
            ("Missing".into(), json!("Enabled")),
        ]);
        normalize_bios_values(&mut values, current.as_object().unwrap(), None).unwrap();
        assert_eq!(
            values,
            HashMap::from([
                ("HTTP".into(), json!("Enable")),
                ("PXE".into(), json!("Disabled")),
                ("Console".into(), json!("Enabled")),
                ("Missing".into(), json!("Enabled"))
            ])
        );
    }
}
