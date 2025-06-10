import pandas as pd
from benchmark1.rekeyRunner import RekeyManager
import time

# --- Configuration ---
algorithms = ["TreeKEM", "Hybrid", "AES-GCM", "RatchetTree"]
max_group_size = 1000 # Test up to 100 users sequentially
output_file = "sequential_rekey_results.csv"

def run_sequential_rekey_experiment():
    """
    Runs a sequential rekeying experiment, measuring the time to add each
    new user to an ever-growing group. This correctly captures costs like
    tree expansion.
    """
    all_results = []
    
    for algo in algorithms:
        print(f"\n--- Running Sequential Test for Algorithm: {algo} ---")
        
        # For each algorithm, start with a fresh manager
        manager = RekeyManager(algo)
        
        # Initialize the group with the first 2 users (minimum size)
        # We don't time this part.
        manager.initialize_group(2)
        
        # Sequentially add users from 2 up to the max size and time each step
        for current_size in range(2, max_group_size):
            
            # This is the operation we are timing: adding the next user
            start_time = time.perf_counter()
            manager.add_user(current_size)
            end_time = time.perf_counter()
            
            elapsed_ms = (end_time - start_time) * 1000
            
            transition = f"{current_size} -> {current_size + 1}"
            print(f"  {algo} | {transition}: {elapsed_ms:.2f} ms")
            
            all_results.append({
                "Algorithm": algo,
                "GroupSize_End": current_size + 1,
                "Operation": "add",
                "Time (ms)": elapsed_ms
            })

    # Save all results to a CSV file
    if all_results:
        df = pd.DataFrame(all_results)
        df.to_csv(output_file, index=False)
        print(f"\n✅ Sequential experiment complete. Results saved to '{output_file}'")

if __name__ == "__main__":
    run_sequential_rekey_experiment()