import re
import sys

def audit_lighthouse_schema(schema_text):
    # Regex to extract types/queries/mutations and block bodies
    block_pattern = re.compile(r'(type|extend type|input)\s+(\w+)\s*(?:@\w+\s*\(.*?\))?\s*\{(.*?)\}', re.DOTALL)
    # Regex to grab individual fields inside blocks
    field_pattern = re.compile(r'(\w+)(?:\s*\([^)]*\))?\s*:\s*([^@\n\s]+)(.*)', re.MULTILINE)
    
    findings = []
    
    blocks = block_pattern.findall(schema_text)
    for block_type, block_name, block_content in blocks:
        # Check field-level rules
        fields = field_pattern.findall(block_content)
        for field_name, field_returns, directives_str in fields:
            
            # --- VULNERABILITY 1: UNGUARDED DATA FETCHING ---
            # Data exposure risk if database fetching occurs without access checks
            fetch_directives = ['@all', '@find', '@paginate', '@first', '@hasMany', '@belongsTo']
            auth_directives = ['@guard', '@can', '@whereAuth']
            
            has_fetch = any(d in directives_str for d in fetch_directives)
            has_auth = any(d in directives_str for d in auth_directives)
            
            if has_fetch and not has_auth:
                findings.append({
                    "severity": "HIGH",
                    "location": f"{block_name}.{field_name}",
                    "issue": "Unguarded Data Fetching",
                    "details": f"Field triggers direct Eloquent fetching but lacks an authorization check (@guard/@can)."
                })
                
            # --- VULNERABILITY 2: MISSING MUTATION VALIDATION ---
            # Check for lack of @rules on creation/updates which opens up injection or invalid state creation
            mutation_directives = ['@create', '@update']
            if any(d in directives_str for d in mutation_directives) and '@rules' not in directives_str:
                findings.append({
                    "severity": "MEDIUM",
                    "location": f"{block_name}.{field_name}",
                    "issue": "Missing Input Validation",
                    "details": "Mutation alters state but does not enforce Laravel input validation (@rules)."
                })

            # --- VULNERABILITY 3: DANGEROUS UPSERT EXPOSURE ---
            # Upsert is risky because it creates or updates depending on inputs
            if '@upsert' in directives_str and not has_auth:
                findings.append({
                    "severity": "CRITICAL",
                    "location": f"{block_name}.{field_name}",
                    "issue": "Insecure @upsert Operation",
                    "details": "@upsert directive used without explicit authorization. May allow arbitrary record overrides."
                })

    return findings

def print_report(findings):
    if not findings:
        print("\033[92m[✓] No basic Lighthouse security anomalies detected.\033[0m")
        return
        
    print(f"\033[91m[!] Found {len(findings)} security concerns:\033[0m\n")
    for idx, f in enumerate(findings, 1):
        color = "\033[91m" if f['severity'] in ['HIGH', 'CRITICAL'] else "\033[93m"
        print(f"{idx}. {color}[{f['severity']}]\033[0m \033[1m{f['location']}\033[0m: {f['issue']}")
        print(f"   Description: {f['details']}\n")

if __name__ == "__main__":
    print("--- Auditing Schema ---")
    schema_path = sys.argv[1]
    with open(schema_path, "r") as schema_file:
        results = audit_lighthouse_schema(schema_file.read())
        print_report(results)
