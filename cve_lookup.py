import requests
import sys
import json

# This is the official endpoint for the NIST NVD API v1.0
# It's the "phone number" for the vulnerability database.
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/1.0"

def search_cve_by_keyword(keyword, limit=5):
    print(f"\n[+] Querying NVD database for keyword: '{keyword}' (Limit: {limit} keywrods)")

    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
    }

    #params is a dictionary that requests will automatically convert into a clean URL query string.
    parameters = {
        'keyword' : keyword,
        'resultsPerPage' : limit
    }

    try: 
        #Make the API call
        response = requests.get(NVD_API_URL,params=parameters,headers=headers,timeout=10)

        #Check if the requests was succesfull
        response.raise_for_status() # Raises an HTTPError for bad responses

        api_data = response.json()

        return api_data
    except requests.exceptions.HTTPError as e:
        if e.response.status_code == 403:
            print(f"[ERROR] HTTP Error: 403 Forbidden. The API is blocking us.")
            print("  Reason: This is likely due to API rate limits or a blocked User-Agent.")
            print("  The User-Agent in this script might be too common. Try again later.")
        else:
            print(f"[ERROR] HTTP Error: {e.response.status_code} {e.response.reason}")
    except requests.exceptions.ConnectionError:
        print(f"[ERROR] Connection error: Could not connect to {NVD_API_URL}")
    except requests.exceptions.Timeout:
        print("[ERROR] Requests timed out!")
    except json.JSONDecodeError:
        print("[ERROR] Failed to decode json response from API")
    return None

def parse_and_print_results(cve_data):
    if not cve_data:
        print("[INFO] No data received from API")
    
    # 1. Check the 'result' and 'CVE_Item' keys
    #This is how you navigate a JSON structure
    try:
        total_results = cve_data.get('total_results',0)
        if total_results == 0:
            print(f"[-] No CVEs found matching that keyword.")
            return
        print(f"[+] Found {total_results} total matching CVEs. Showing the {len(cve_data['result']['CVE_Items'])} most recent:")
        
        for item in cve_data['result']['CVE_Items']:
            # Navigate the dictionary part
            cve_id = item['cve']['cve_data_meta']['ID']
            published_data = item['publishedDate']

            # Not all CVEs have a description so we use .get()
            description_node = item['cve']['description']['description_data']
            description = "No description available"
            if description_node:
                description = description_node[0]['value']
            # Clean report
            print("\n----------------------------------------")
            print(f" ID: {cve_id}")
            print(f" Published: {published_data}")
            print(f" description: {description[:150]}...")

            #Check for CVSS v3 score(Severity)
            if 'impact' in item and 'baseMetricV3' in item['impact']:
                severity = item['impact']['baseMetricV3']['cvssV3']['baseSeverity']
                score = item['impact']['baseMetricV3']['cvssv3']['baseSeverity']
                print(f" Severity(CVSS_V3): {severity} (Score: {score})")
            else:
                print(" Severity: Not scored")
    except KeyError as e:
        print(f"\n[ERROR] Failed to parse the API response. Missing Key: {e}")
        print("This can happen if the API structure changes.")
    except Exception as e:
        print(f"\n[ERROR] An unexcepted error occured during parsing: {e}")

if __name__ == "__main__":
    
    print("--- NIST NVD CVE Lookup Tool Started ---")
    
    try:
        # Get keyword from user
        search_term = input("Enter a product keyword (e.g., 'Apache 2.4.1', 'OpenSSH 8.2', 'Windows 10'): ").strip()
        
        if not search_term:
            print("[ERROR] No keyword provided. Exiting.")
            sys.exit(1)
            
        # 1. Search the API
        data = search_cve_by_keyword(search_term, limit=5)
        
        # 2. If search was successful, parse and print
        if data:
            parse_and_print_results(data)
            
    except KeyboardInterrupt:
        print("\n[!] User interrupted the scan. Exiting.")
    
    print("\n--- Lookup Finished ---")
