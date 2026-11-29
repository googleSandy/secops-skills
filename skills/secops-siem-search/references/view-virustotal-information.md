# Source: https://docs.cloud.google.com/chronicle/docs/investigation/view-virustotal-information

# View VirusTotal information
Supported in:    Unified SecOps   SIEM
Use Google Security Operations's integration with VirusTotal to pivot from finding domains linked to an asset in Google SecOps to viewing information about that domain from VirusTotal and launching VirusTotal Graph.
VirusTotal Graph is a visualization tool built on top of the VirusTotal dataset. It analyzes the relationship between files, URLs, domains, IP addresses, and other items encountered. VirusTotal Graph helps to illustrate the interconnections between potentially malicious domains and the assets within your enterprise. Note: Some of the VirusTotal information is only available with a VirusTotal Enterprise account.
To view VirusTotal Context for a domain, complete the following steps: Note: The same steps apply when you investigate an IP address or file hash in SIEM Search.
Go to Investigation > SIEM Search and run a UDM query for a suspicious domain (for example, `target.hostname = "example.com"`). For more information, see Investigate an entity in SIEM Search.
On the Overview tab, in the Search summary panel, click VT Context to open the VT Context window. The numbers next to VT Context indicate the number of security vendors that flagged this domain as malicious.
The VT Context window opens to the Detections tab. This tab displays more information from VirusTotal with regards to what is known about this domain, for example, whether or not the domain is malicious.
Detections tab
Click the IoCs tab to view any of the IoCs VirusTotal has in its database for this domain. To view the VirusTotal IoCs, you must have a VirusTotal Enterprise account. Enter your VirusTotal login credentials when asked.
IoCs tab
Click the Graph tab to open the control to launch VirusTotal Graph. To use VirusTotal Graph, you must have a VirusTotal Enterprise account. Enter your VirusTotal login credentials when asked.
VirusTotal Graph