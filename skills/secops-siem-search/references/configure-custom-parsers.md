# Source: https://docs.cloud.google.com/chronicle/docs/event-processing/configure-custom-parsers

# Configure custom parsers
Supported in:    Unified SecOps   SIEM
This document provides guidance on how to create custom parsers for cases where a prebuilt parser isn't available or when you want more control. Custom parsers appear in the parsers list, alongside prebuilt parsers.
Common use cases include:
Ingesting log data for a log type that doesn't have a prebuilt parser.
Use one of the following methods:  Create a custom parser based on mapping instructions to raw logs. Create a custom parser based on an existing parser.
Create a custom parser to skip prebuilt parser updates.
## Limitations and unsupported operations
When you create and manage custom parsers, consider the following operational boundaries:  Parser syntax versus YARA-L detection rules: Ingestion parsers and parser extensions use Logstash Grok and configuration syntax with filters (for example, `grok`, `mutate`, `json`, `date`, and `base64`) at ingestion time to parse raw logs into the Unified Data Model (UDM). Parsers can't use YARA-L syntax, outcome blocks, or generator functions (such as `yield`). YARA-L 2.0 is strictly a detection engine query language evaluated downstream on normalized UDM events for threat alerting and can't parse raw logs, mutate UDM fields, or drop incoming log traffic. 1:1 ingestion model: Google SecOps custom parsers operate strictly on a 1:1 relationship. Custom parsers can't de-batch, loop, or split a single log entry containing multiple embedded events (such as JSON arrays or concatenated strings) into separate UDM events. You must split multi-event payloads before ingestion by using log collection pipelines such as BindPlane OP, OpenTelemetry Collector, Fluent Bit, or a pre-ingestion Cloud Run function. `drop {}` filter behavior: The `drop {}` filter in a parser suppresses UDM event generation only. When a parser drops a log, Google SecOps doesn't create a UDM record, and detection rules can't evaluate the event. However, Google SecOps retains the original raw log in the immutable raw repository for compliance and audit retention. The raw log remains searchable through Raw Log Search. To drop logs before storage, configure filtering upstream in your forwarder or collector. Forward-only parsing by default: When you activate a custom parser, it applies to newly ingested logs only from the time of activation. If there is a critical business need to apply custom parser mappings to existing historical logs, you can request a backend Log Replay task. For more information, see Re-parse historical data (Log Replay). Parser activation propagation window and payload deduplication: After you submit or activate a custom parser, allow 15 to 30 minutes for the configuration to propagate across backend ingestion workers. Raw log batches ingested during this window aren't processed by the new parser. If no active parser exists for the log type, those batches fail to parse into UDM events. Because Google SecOps applies batch deduplication, it rejects identical re-uploaded raw log payloads as duplicates and doesn't re-parse them. To re-parse previously ingested batches, request a backend Log Replay task.
## Create a custom parser based on mapping instructions
You can create a custom parser by writing code that converts the original raw log to a UDM record.
Additional reading:  For more information about the structure of a parser, see Overview of log parsing. For more information about parser syntax, see Parser syntax reference.
When creating a parser, aim to populate as many important UDM fields as possible.
Go to Settings > Data Management > Parsers. If you are on a SIEM-only platform, go to Settings > Parsers.
Click Create Parser.
Select an appropriate log source from the Log Source list.
Select Start with Raw Logs Only to create a new parser according to your requirements.
Click Create.
Enter your code in the Parser Code Terminal. For more information, see Create a code snippet mapping instruction.
Note: Make sure that your custom parser logic correctly maps and produces valid, current timestamps. If a custom parser incorrectly maps timestamps to a date outside of your standard retention window, the data is successfully ingested but will remain unsearchable in the user interface. Since search features rely on event timestamps for filtering, data mapped to an incorrect date is effectively invisible despite successful ingestion.
Optional: Click edit Edit to edit the existing raw log or copy.
Optional: Click refresh Load to load the latest raw log.
Click Preview to view the UDM output. An error message is displayed if the code is incorrect.
In the preview, you can use the statedump filter plugin to validate a parser's internal state. For more information, see Validate data using statedump plugin.
Click Validate to validate the custom parser.
The validation process may take a few minutes, so we recommend that you preview the custom parser first, make changes if required, and then validate the custom parser.
Click Submit.
Allow 15 to 30 minutes for the parser to propagate across backend ingestion workers before sending new logs. For more information, see Limitations and unsupported operations.
## Create a custom parser based on an existing parser
Use an existing parser as a template to create a new custom parser. This method supports only the code-based approach. To get started, follow these steps:
Go to Settings > Data Management > Parsers. If you are on a SIEM-only platform, go to Settings > Parsers.
Click Create Parser.
Select an appropriate log source from the Log Source list.
Select Start with an Existing Prebuilt Parser to use an existing parser as a base to create a new custom parser. Note: If the selected log source does not have a prebuilt parser then this option is not displayed.
Click Create.
Edit your code in the Parser Code Terminal. For more information, see Create a code snippet mapping instruction.
Optional: Click edit Edit to edit the raw log.
Optional: Click refresh Refresh to refresh the raw log.
As you add code to build the parser, click Preview to view the UDM output. An error message is displayed if the code is incorrect.
In the preview, you can use the statedump filter plugin to validate the internal state of a parser. For more information, see Validate data using statedump plugin.
Click Validate to validate the custom parser.
The validation process may take a few minutes, so we recommend that you preview the custom parser first, make changes if required, and then validate the custom parser.
Click Submit.
Allow 15 to 30 minutes for the parser to propagate across backend ingestion workers before sending new logs. For more information, see Limitations and unsupported operations.
## Make a custom parser inactive
Go to Settings > Data Management > Parsers. If you are on a SIEM-only platform, go to Settings > Parsers.
Click more_vert Menu against the parser that you want to make inactive and select Make inactive from the list.
The Make parser inactive dialog appears.
Click Make inactive.
Allow 15 to 30 minutes for the deactivation to propagate across backend ingestion workers. After propagation completes, the current prebuilt parser version becomes the default parser (if one exists for the log type).
## Delete a custom parser
Go to Settings > Data Management > Parsers. If you are on a SIEM-only platform, go to Settings > Parsers.
Click more_vert Menu against the custom parser that you want to delete and select Delete from the list. Note: You cannot delete a prebuilt parser.
The Delete custom parser dialog appears.
Click Delete.
Allow 15 to 30 minutes for the deletion to propagate across backend ingestion workers. If a prebuilt parser exists for the log type, its current version becomes active.
## Create an extension
Parser extensions provide a flexible way to extend the capabilities of existing custom parsers. They don't replace custom parsers. Instead, they enable the seamless extraction of additional fields from the original raw log into the UDM record. A parser extension is different from a custom parser.
To create a parser extension, see Using parser extensions.
## Validation status
The Validation column displays the status of the validation test for either the custom parser or for the parser extension.  Parser failed: Custom parser validation failed Parser Validation passed: Custom parser validation successful Skipped: Custom parser is not validated Skipped for Extension: Parser extension is not validated