import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from scipy.stats import kruskal
import scikit_posthocs as sp

# --- 1. LOAD DATA FROM FILE ---
# The script will look for this file in the same directory.
results_filename = 'rekeying_results.csv'

try:
    df = pd.read_csv(results_filename)
    print(f"✅ Successfully loaded data from '{results_filename}'.")
except FileNotFoundError:
    print(f"❌ Error: The file '{results_filename}' was not found.")
    print("Please make sure your data file is named correctly and is in the same folder as this Python script.")
    exit() # Stop the script if the data can't be found.

# --- 2. PRE-PROCESSING ---
# Filter out AES-GCM as requested
df = df[df['Algorithm'] != 'AES-GCM']

# Rename algorithms for clarity in the report and plots.
df['Algorithm'] = df['Algorithm'].replace({
    'RatchetTree': 'Double Ratchet (New)',
    'DoubleRatchet': 'Double Ratchet (Old)'
})

print("✅ Pre-processing complete. Renamed algorithms for clarity.")

# Define a significance level
alpha = 0.05
sns.set_theme(style="whitegrid")

# --- 3. STATISTICAL ANALYSIS ---
print("\n" + "="*60)
print("STATISTICAL TEST RESULTS")
print("="*60)
for size in sorted(df['Group Size'].unique()):
    for op in df['Operation'].unique():
        print(f"\n--- Analysis for: Group Size = {size}, Operation = '{op}' ---\n")
        subset = df[(df['Group Size'] == size) & (df['Operation'] == op)]
        
        grouped_data = [group['Time (ms)'].values for name, group in subset.groupby('Algorithm')]
        
        if len(grouped_data) < 2:
            print("Not enough algorithm groups for comparison.\n")
            continue

        # Kruskal-Wallis H-test
        stat, p_kruskal = kruskal(*grouped_data)
        print(f"Kruskal-Wallis Test: H-statistic = {stat:.4f}, p-value = {p_kruskal:.4f}")

        if p_kruskal < alpha:
            print(f"Result: Significant difference detected (p < {alpha}).")
            dunn_results = sp.posthoc_dunn(subset, val_col='Time (ms)', group_col='Algorithm', p_adjust='bonferroni')
            print("\nDunn's Post-Hoc Test Results (p-values):\n")
            print(dunn_results)
        else:
            print(f"Result: No significant difference detected (p >= {alpha}).")

# --- 4. VISUALIZATION OF SCALABILITY ---
print("\n\n" + "="*60)
print("GENERATING SCALABILITY PLOTS 📈")
print("="*60)

# Calculate mean times for plotting
mean_times = df.groupby(['Algorithm', 'Group Size', 'Operation'])['Time (ms)'].mean().reset_index()

for op in df['Operation'].unique():
    plt.figure(figsize=(12, 7))
    
    # Filter data for the current operation --- THIS LINE WAS MISSING ---
    plot_data = mean_times[mean_times['Operation'] == op]
    
    # Create the line plot
    ax = sns.lineplot(
        data=plot_data,
        x='Group Size',
        y='Time (ms)',
        hue='Algorithm',
        marker='o',
        linewidth=2.5
    )
    
    # Set scales to logarithmic for better visualization of scalability
    ax.set_xscale('log')
    ax.set_yscale('log')
    
    # Set labels and title
    ax.set_title(f'Scalability of Algorithms for "{op.capitalize()}" Operation', fontsize=16)
    ax.set_xlabel('Group Size (Log Scale)', fontsize=12)
    ax.set_ylabel('Mean Time in ms (Log Scale)', fontsize=12)
    ax.legend(title='Algorithm')
    
    # Use fixed-point notation for x-axis ticks instead of scientific notation
    from matplotlib.ticker import ScalarFormatter
    ax.xaxis.set_major_formatter(ScalarFormatter())
    ax.yaxis.set_major_formatter(ScalarFormatter())

    plt.tight_layout()
    
    # Save the figure
    file_name = f'scalability_{op}_plot.png'
    plt.savefig(file_name)
    print(f"\nPlot saved as '{file_name}'")
    
plt.show()