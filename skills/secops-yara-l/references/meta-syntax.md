# Source: https://docs.cloud.google.com/chronicle/docs/yara-l/meta-syntax

# Meta section syntax
Supported in:    Unified SecOps   SIEM
The `meta` section of a YARA-L rule is required and must appear at the start of the query. Note: The `meta` section is not used in search or dashboard queries.
This section can include multiple lines, where each line defines a key-value pair. The `key` is a string value without quotes, and the `value` is a string with quotes, such as: `<key> = "<value>"`
For example:
```
rule failed_logins_from_new_location {
  meta:
   author = "Security Team"
   description = "Detects multiple failed logins for a user from a new, never-before-seen IP address within 10 minutes."
   severity = "HIGH"

  ... rest of the rule ...
}

```
When a rule generates a detection, the `detection.detection.rule_labels` field stores key-value pairs, such as the `author` key, defined in the rule's `meta` section. To query these labels in dashboards and search, use map syntax—for example, `detection.detection.rule_labels["author"]` or `detection.detection.rule_labels["META_KEY"]`, where `META_KEY` is the metadata key. In composite detection rules, prefix the path with an event variable (for example, `$d.detection.detection.rule_labels["author"]`). The `detection.detection.rule_author` field isn't populated on detections, so querying it returns empty values.
For more information about detection fields, see the YARA-L 2.0 dashboard query library.