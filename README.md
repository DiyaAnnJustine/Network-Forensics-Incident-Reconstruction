\# Network Forensics \& Incident Reconstruction



\## Project Overview



Network Forensics \& Incident Reconstruction is a PCAP-based network investigation system designed to analyze captured network traffic and identify important forensic artifacts associated with a Windows client.



The project combines packet analysis using Scapy with a Flask-based web interface. The system allows an investigator to upload a PCAP file, analyze network traffic, and view the extracted information through a forensic investigation dashboard.



The project focuses on identifying the investigated Windows client, correlating network and user information, analyzing protocols and connections, and presenting the findings in a structured format.



\---



\## Objectives



\- Analyze PCAP network traffic.

\- Identify important source and destination IP addresses.

\- Identify the investigated Windows client.

\- Determine the MAC address associated with the client.

\- Identify the hostname of the Windows system.

\- Identify the Windows user account.

\- Correlate the user account with the user's full name.

\- Analyze Kerberos authentication evidence.

\- Analyze SAMR/DCERPC user information.

\- Analyze NetBIOS Name Service (NBNS) evidence.

\- Analyze TCP, UDP, and ICMP traffic.

\- Identify important network connections.

\- Present the investigation results through a web-based dashboard.



\---



\## Technologies Used



\- Python

\- Scapy

\- Flask

\- HTML

\- CSS

\- Wireshark

\- PCAP network capture files



\---



\## Project Structure



```text

Network-Forensics-Incident-Reconstruction/

│

├── analyzer/

│   ├── main.py

│   ├── app.py

│   └── templates/

│       ├── index.html

│       └── results.html

│

├── Evidence/

│   ├── 01\_Host\_Identification.docx

│   ├── 02\_MAC\_Address.docx

│   ├── 03\_Hostnames.docx

│   ├── 04\_User\_Account.docx

│   ├── 05\_User\_Full\_Name.docx

│   ├── 06\_Network\_Connections.docx

│   ├── 07\_Kerberos\_Evidence.docx

│   ├── 08\_SAMR\_User\_Evidence.docx

│   ├── 09\_NBNS\_Evidence.docx

│   ├── 10\_Protocol\_Analysis.docx

│   └── 11\_Investigation\_Summary.docx

│

├── output/

├── screenshots/

├── pcap/

│

├── requirements.txt

├── README.md

└── .gitignore

