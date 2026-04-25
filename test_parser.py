from modules.partition_parser import run
from modules.file_carver import run as carve_run

image_path = r"D:\uniSem\sem 6\digitalForensics\theory\ssdAndTrimRecoveryTool\ssd_forensics_phase1\ssd_forensics_tool\images\fat-img-kw.dd"
output_dir = r"D:\uniSem\sem 6\digitalForensics\theory\ssdAndTrimRecoveryTool\ssd_forensics_phase1\ssd_forensics_tool\images\carved_output"

print("START")

results = run(image_path)

print("RUN COMPLETED")

print("\n--- HASH ---")
print(results['image_hash'])

print("\n--- NORMAL FILES ---")
for f in results['normal_files']:
    print(f)

print("\n--- DELETED FILES ---")
for f in results['deleted_files']:
    print(f)

print("\n--- CARVING ---")
carve_results = carve_run(image_path, output_dir)
print(carve_results)