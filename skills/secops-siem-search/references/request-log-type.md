# Source: https://docs.cloud.google.com/chronicle/docs/event-processing/request-log-type

# Request prebuilt and create custom log types
Supported in:    Unified SecOps   SIEM
This document describes options to help you process log data that isn't processed by existing Google Security Operations parsers. In such cases, Google SecOps supports the creation of log types to enable parsing and ingestion.
You can choose between the following log types:
## Prebuilt log types
This path is for formats you want to contribute as a platform standard, making them available to all Google SecOps customers.
If the log type is meant for internal use in your tenant, we recommend using a custom log type (even if the product is commercial).
If needed, you can send a request to Google SecOps to have a prebuilt log type added to the platform:    Action item Process and timeline     Request a new log type Contact your Google account manager or support representative to submit the request. Once implemented, the new prebuilt log type is available to all Google SecOps customers.   Request a new prebuilt parser Contact your Google account manager or support representative to submit the request    Note: Google manages requests for a new prebuilt log type or parser as Feature Requests. Therefore, these requests are part of the product backlog with no committed ETA. We strongly advise you to configure your own custom parser / log type to enable immediate ingestion and use.
## Custom log types
This path is recommended for proprietary or tenant-specific logs where speed and privacy are key.
Recommendation: Use a custom log type if the format is intended only for internal use within your tenant, even if the source product is commercial.
Ownership: Created and fully managed by your organization.
Parser requirement: You must configure the corresponding custom parsers in-house.
Availability: Custom log types become available only to your organization approximately 10 minutes after creation. After you create and submit a custom parser, allow 15 to 30 minutes for it to propagate across backend ingestion workers. For more information, see Configure custom parsers.
For information about corresponding prebuilt parsers and custom parsers, see Manage prebuilt and custom parsers.
## Create a custom log type
To create a custom log type, do the following:
Go to Settings > Data Management > Available Log Types. If you are on a SIEM-only platform, go to Settings > Available Log Types. You can view available log types using the Search feature.
Click Create Custom Log Type.
Under the Create a custom log type on your own, enter details for your log type.
For example, to create a custom log type for Azure Key Vault logging, complete the following:
In the Vendor/Product field, enter `Azure Key Vault logging`.
In the Log Type field, enter `AZURE_KEYVAULT_LOGGING`.
Click Create Log Type. Note that the `_CUSTOM` suffix is added to the log type.
Wait 10 minutes to ensure that the new log type is available in all components before creating feeds with it.
The custom log type limitations are:
Total: 400
Daily: 25
Hourly: 8