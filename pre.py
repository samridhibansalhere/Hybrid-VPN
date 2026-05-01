import csv

input_file = r"E:\vpn\dataset\ip_intelligence_dataset\FINAL.csv"
output_file = r"E:\vpn\dataset\ip_intelligence_dataset\FINAL_CLEAN_UTF8.csv"

seen_header = False
expected_cols = 19

with open(input_file, "r", encoding="cp1252", errors="ignore") as infile, \
     open(output_file, "w", newline="", encoding="utf-8") as outfile:

    reader = csv.reader(infile)
    writer = csv.writer(outfile)

    for row in reader:
        if not row:
            continue

        # Remove duplicate headers
        if row[0] == "ipaddr":
            if seen_header:
                continue
            seen_header = True

        # Keep only valid rows
        if len(row) == expected_cols:
            writer.writerow(row)

print("FINAL CLEAN FILE READY")
