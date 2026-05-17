#analyzer.py
# Python Security Log Analyzer
# Reads a sample auth log file, counts failed login attempts by IP,
# flags suspicious IPs, and writes a report.

# Threshold for flagging an IP as suspicious
FAILED_LOGIN_THRESHOLD = 5

def read_log_file(filename):
    """
    Opens the log file and returns a  list of lines.
    Returns an empty list if the file is not found.
    """
    try:
        with open(filename, "r") as f:
            lines = f.readlines()
        return lines
    except FileNotFoundError:
        print(f"Error: Could not find log file '{filename}'")
        return []
    


def count_failed_logins(log_lines):
    """
    Goes through each line in the log.
    If the line contains 'FAILED LOGIN', extracts the IP address
    and adds it to a dictionary that tracks how many times ach IP failed.
    """
    failed_counts = {}

    for line in log_lines:
        if "FAILED LOGIN" in line:
            #split by spaces and look for the part that starts with ip=
            parts = line.split()
            ip_address = None

            for part in parts:
                if part.startswith("ip="):
                    ip_address = part.split("=")[1]
                    break

            if ip_address:
                if ip_address in failed_counts:
                    failed_counts[ip_address] += 1
                else:
                    failed_counts[ip_address] = 1

    return failed_counts



def get_suspicious_ips(failed_counts, threshold):
    """
    Returns a list of IP addresses that have failed login attempts
    at or above the given threshold.
    """
    suspicious = []
    for ip, count in failed_counts.items():
        if count >= threshold:
            suspicious.append(ip)
    return suspicious



def build_report(failed_counts, suspicious_ips):
    """
    Builds the report as a list of strings (lines).
    This makes it easy to both print and save to a file.
    """

    report_lines = []

    report_lines.append("=" * 45)
    report_lines.append("Log Analysis Report")
    report_lines.append("=" *45)
    report_lines.append("")

    report_lines.append("Failed Login Attempts by IP Address:")
    report_lines.append("-" * 45)

    if not failed_counts:
        report_lines.append("No failed login attempts found.")
    else:
        #sort by number of failures
        sorted_ips = sorted(
            failed_counts.items(),
            key=lambda x: x[1],
            reverse=True
        )


        for ip, count in sorted_ips:
            flag = ""
            if ip in suspicious_ips:
                flag = "   <---SUSPICIOUS"
            report_lines.append(f" {ip:20} {count} failed attempts{flag}")

    report_lines.append("")
    report_lines.append(f"Threshold for suspicious activity: {FAILED_LOGIN_THRESHOLD}+ failures")
    report_lines.append("")

    if suspicious_ips:
        report_lines.append("Flagged Suspicious IPs:")
        report_lines.append("-" * 45)
        for ip in suspicious_ips:
            report_lines.append(f" {ip} ({failed_counts[ip]}) failures")
    else:
        report_lines.append("No suspicious IPs detected.")

    report_lines.append("")
    report_lines.append("=" * 45)

    return report_lines




def save_report(report_lines, output_file):
    """
    Writes the report lines to a text file.
    """
    with open(output_file, "w") as f:
        for line in report_lines:
            f.write(line + "\n")
    print(f"\nReport saved to '{output_file}'")


def main():
    log_file = "sample_log.txt"
    output_file = "report.txt"

    print(f"Reading log file: {log_file}")

    #Read log file
    log_lines = read_log_file(log_file)

    if not log_lines:
        print("No log data to analyze. Exiting.")
        return
    
    print(f" {len(log_lines)} lines read.")

    #Count failed logins by IP

    failed_counts = count_failed_logins(log_lines)
    print(f" {len(failed_counts)} unique IPs with failed logins found.")

    #Find suspicious IPs
    suspicious_ips = get_suspicious_ips(failed_counts, FAILED_LOGIN_THRESHOLD)

    #print to terminal
    report_lines = build_report(failed_counts, suspicious_ips)
    print("")
    for line in report_lines:
        print(line)

    #Save to file
    save_report(report_lines, output_file)



#Allows the script to run when executed directly
if __name__ == "__main__":
    main()


