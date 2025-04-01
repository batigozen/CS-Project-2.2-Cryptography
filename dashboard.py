from dash import Dash, dcc, html, callback_context
from dash.dependencies import Input, Output, State
import pandas as pd
from encryption_manager import EncryptionManager
from data_logger import DataLogger
import random
import os
import simulation
# Initialize logging
DataLogger.init_csv()

# Dash App
app = Dash(__name__)

app.layout = html.Div([
    html.H1("Encryption Performance Simulator"),

    html.Label("Select Algorithm:"),
    dcc.RadioItems(
        id="algorithm-radio",
        ## add options for AES-GCM, Double Ratchet, TreeKEM (MLS), and Hybrid (AES + RSA/ECIES)
        options=[{"label": "AES-GCM", "value": "AES-GCM"}, {"label": "Double Ratchet", "value": "Double Ratchet"}, {"label": "TreeKEM (MLS)", "value": "TreeKEM (MLS)"}, {"label": "Hybrid (AES + RSA/ECIES)", "value": "Hybrid (AES + RSA/ECIES)"}],
        value="AES-GCM",
        inline=True  # Displays options horizontally
    ),

    html.Label("Select Group Size:"),
    dcc.Dropdown(
        id="group-size-dropdown",
        options=[{"label": str(size), "value": size} for size in [5, 50, 100, 1000, 10000]],
        value=5
    ),

    html.Label("Select Message Size (Bytes):"),
    dcc.Dropdown(
        id="message-size-dropdown",
        options=[{"label": f"{size}B", "value": size} for size in [128, 1024, 10240]],
        value=128
    ),

    html.Button("Simulate", id="simulate-btn", n_clicks=0),
    html.Button("Clear Data", id="clear-btn", n_clicks=0),

    dcc.Graph(id="encryption-time-graph"),
    dcc.Graph(id="cpu-memory-usage-graph")
])

@app.callback(
    [Output("encryption-time-graph", "figure"),
     Output("cpu-memory-usage-graph", "figure")],
    [Input("simulate-btn", "n_clicks"),
     Input("clear-btn", "n_clicks")],
    [State("algorithm-radio", "value"),
     State("group-size-dropdown", "value"),
     State("message-size-dropdown", "value")]
)
def update_graphs(simulate_clicks, clear_clicks, algorithm, group_size, message_size):
    ctx = callback_context

    if not ctx.triggered:
        return {}, {}

    triggered_id = ctx.triggered[0]["prop_id"].split(".")[0]

    if triggered_id == "clear-btn":
        # Clear CSV and reset graphs
        if os.path.exists(DataLogger.LOG_FILE):
            os.remove(DataLogger.LOG_FILE)
        return {}, {}

    elif triggered_id == "simulate-btn":
        # Run encryption test
        key = bytes(random.getrandbits(8) for _ in range(32))  # AES-256 key
        plaintext = bytes(random.getrandbits(8) for _ in range(message_size))

        enc_manager = EncryptionManager(algorithm)
        nonce, ciphertext, tag, enc_time = enc_manager.encrypt(plaintext, key)
        _, dec_time = enc_manager.decrypt(nonce, ciphertext, tag, key)

        overhead = len(ciphertext) - len(plaintext)

        # Log results
        DataLogger.log_result(algorithm, group_size, message_size, enc_time, dec_time, overhead)
        simulation.run_test(algorithm, group_size, message_size)

    # Load data
    df = DataLogger.load_data()

    if df.empty:
        return {}, {}

    fig1 = {
        "data": [
            {"x": df["Group Size"], "y": df["Encryption Time (ms)"], "type": "line", "name": "Encryption Time"},
            {"x": df["Group Size"], "y": df["Decryption Time (ms)"], "type": "line", "name": "Decryption Time"}
        ],
        "layout": {"title": "Encryption & Decryption Time vs Group Size"}
    }

    fig2 = {
        "data": [
            {"x": df["Group Size"], "y": df["CPU Usage (%)"], "type": "line", "name": "CPU Usage"},
            {"x": df["Group Size"], "y": df["Memory Usage (%)"], "type": "line", "name": "Memory Usage"}
        ],
        "layout": {"title": "CPU & Memory Usage vs Group Size"}
    }

    return fig1, fig2

if __name__ == "__main__":
    app.run(debug=True)
