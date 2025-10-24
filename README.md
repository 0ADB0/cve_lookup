## Description

This tool is a Python script that queries the official **NIST National Vulnerability Database (NVD)** to find publicly known cybersecurity vulnerabilities (CVEs) associated with a given keyword.

In a real-world penetration test, a scanner (like Project 12) might identify a service (e.g., "Apache 2.4.49"). This tool performs the critical *next step*: it takes that service name and looks up *known, exploitable* vulnerabilities for it.

This project demonstrates how to interact with a professional, external REST API, parse its complex `JSON` response, and format that data into a human-readable report. This is the "brain" that was inside the advanced `VulnScanner` (Project 11).

## Features

* **Official NVD API Integration:** Connects directly to the `services.nvd.nist.gov` REST API endpoint.
* **Keyword Search:** Uses `requests` `GET` parameters to query the database for any keyword (product, version, etc.).
* **Robust Error Handling:** Manages `HTTPError`, `ConnectionError`, `Timeout`, and `JSONDecodeError` to fail gracefully.
* **Complex JSON Parsing:** Navigates the deep, nested dictionary structure of a standard NVD API response.
* **Clean Reporting:** Extracts the most critical data (CVE ID, Description, Publish Date, and Severity Score) and formats it clearly.

## How to Use

1.  **Prerequisites:** This tool requires the `requests` library.
    ```bash
    pip install requests
    ```

2.  **Run the Script:**
    ```bash
    python cve_lookup.py
    ```

3.  **Enter a Keyword:** When prompted, enter a product name and version.

## Example Usage and Output

*(Testing for a *known* vulnerable version of Apache)*
--- NIST NVD CVE Lookup Tool Started --- Enter a product keyword (e.g., 'Apache 2.4.1', 'OpenSSH 8.2', 'Windows 10'): Apache 2.4.49

[+] Querying NVD database for keyword: 'Apache 2.4.49' (Limit: 5 results) [+] Found 16 total matching CVEs. Showing the 5 most recent:

ID: CVE-2022-28615 Published: 2022-08-25T20:15:10.027 Description: Apache HTTP Server 2.4.53 and earlier may not send the X-Frame-Options header if the underlying content generator sends it.... Severity (CVSS v3): MEDIUM (Score: 5.3)

ID: CVE-2022-28614 Published: 2022-08-25T20:15:09.957 Description: Apache HTTP Server 2.4.53 and earlier may not parse the list of supplied Ciphersuites... Severity (CVSS v3): MEDIUM (Score: 5.3)

... (and 3 more results) ...

--- Lookup Finished ---