from dash import Dash, dcc, html, callback_context
from dash.dependencies import Input, Output, State
import os
import random
import pandas as pd
from benchmark.logger import DataLogger
from benchmark.runner import EncryptionManager

# Initialize logging
DataLogger.init_csv()

# Dash App
app = Dash(__name__)

app.layout = html.Div([
    html.H1("Encryption Performance Simulator"),

    html.Label("Select Algorithm:"),
    dcc.RadioItems(
        id="algorithm-radio",
        options=[{"label": "AES-GCM", "value": "AES-GCM"}],  # Add other algorithms later
        value="AES-GCM",
        inline=True  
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
        if os.path.exists(DataLogger.LOG_FILE):
            ## Clear the log file  , but keep the header
            with open(DataLogger.LOG_FILE, 'r') as file:
                lines = file.readlines()
                header = lines[0]  # Keep the header
                data = lines[1:]  # Keep the data

            with open(DataLogger.LOG_FILE, 'w') as file:
                file.write(header)
        return {}, {}

    elif triggered_id == "simulate-btn":
        enc_manager = EncryptionManager(algorithm)
        enc_manager.run_test(group_size, message_size)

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
