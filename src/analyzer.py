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


lines = read_log_file("../sample_logs/sample_log.txt")
counts = count_failed_logins(lines)
print(counts)



#def get_suspicious_ips(failed_counts, threshold):






#def build_report(failed_counts, suspicious_ips):





#def save_report(report_lines, output_file):





#def main():



