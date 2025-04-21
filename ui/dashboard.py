import csv
from dash import Dash, callback, dcc, html, callback_context
import dash
from dash.dependencies import Input, Output, State
import os
import pandas as pd
from benchmark.logger import DataLogger
from benchmark.runner import EncryptionManager
from ui.chat import create_chat_layout
DataLogger.init_csv()

app = Dash(__name__)
app.title = "Encryption Benchmark Visualizer"

button_style = {
    "padding": "12px 24px",
    "fontSize": "16px",
    "borderRadius": "8px",
    "border": "none",
    "cursor": "pointer",
    "boxShadow": "0 4px 6px rgba(0, 0, 0, 0.1)",
    "transition": "background-color 0.3s ease",
    "fontWeight": "bold"
}

# Encryption Visualizer Layout
def create_visualizer_layout():
    return html.Div(
        style={
            "fontFamily": "Segoe UI, sans-serif",
            "margin": "10px",
            "padding": "20px",
            "borderRadius": "10px",
            "backgroundColor": "#e8efff",
        },
        children=[
            html.H1(
                "Encryption Performance Visualizer",
                style={
                    "textAlign": "center",
                    "color": "#333",
                    "fontSize": "40px",
                    "marginBottom": "20px",
                    "fontWeight": "bold",
                },
            ),
            html.Div(
                style={
                    "display": "flow",
                    "gridTemplateColumns": "1fr 1fr",
                    "gap": "20px",
                    "marginBottom": "30px",
                },
                children=[
                    html.Div(
                        [
                            html.Label(
                                "Select Algorithm:",
                                style={
                                    "fontWeight": "bold",
                                    "marginBottom": "10px",
                                    "fontSize": "30px",
                                },
                            ),
                            dcc.Checklist(
                                id="algorithm-checklist",
                                options=[
                                    {"label": "AES-GCM", "value": "AES-GCM"},
                                    {"label": "Double Ratchet", "value": "DoubleRatchet"},
                                    {"label": "Hybrid (AES+RSA)", "value": "Hybrid"},
                                    {"label": "TreeKEM", "value": "TreeKEM"},
                                ],
                                value=["AES-GCM"],  # default selection
                                labelStyle={"marginBottom": "8px", "fontSize": "18px"},
                                style={
                                    "fontWeight": "bold",
                                    "padding": "10px",
                                    "borderRadius": "8px",
                                    "backgroundColor": "#f0f4ff",
                                    "width": "100%",
                                },
                            ),
                        ]
                    ),
                    html.Div(
                        [
                            html.Label(
                                "Graph X-Axis:",
                                style={
                                    "fontWeight": "bold",
                                    "marginBottom": "10px",
                                    "fontSize": "25px",
                                },
                            ),
                            dcc.RadioItems(
                                id="xaxis-radio",
                                options=[
                                    {"label": "Group Size", "value": "Group Size"},
                                    {"label": "Message Size", "value": "Message Size"},
                                ],
                                value="Group Size",
                                labelStyle={"marginBottom": "8px", "fontSize": "18px"},
                                style={
                                    "fontWeight": "bold",
                                    "padding": "10px",
                                    "borderRadius": "8px",
                                    "backgroundColor": "#f0f4ff",
                                    "width": "100%",
                                },
                            ),
                        ]
                    ),
                ],
            ),
            html.Div(
                style={"display": "flex", "gap": "20px", "marginBottom": "20px"},
                children=[
                    html.Div(
                        [
                            html.Label(
                                "Group Size:",
                                style={
                                    "fontWeight": "bold",
                                    "marginBottom": "10px",
                                    "fontSize": "25px",
                                },
                            ),
                            dcc.Dropdown(
                                id="group-size-dropdown",
                                options=[
                                    {"label": str(size), "value": size}
                                    for size in [5, 50, 100, 1000, 10000]
                                ],
                                value=5,
                                style={
                                    "fontWeight": "bold",
                                    "width": "100%",
                                    "padding": "8px",
                                    "borderRadius": "8px",
                                },
                            ),
                        ]
                    ),
                    html.Div(
                        [
                            html.Label(
                                "Message Size (Bytes):",
                                style={
                                    "fontWeight": "bold",
                                    "marginBottom": "10px",
                                    "fontSize": "25px",
                                },
                            ),
                            dcc.Dropdown(
                                id="message-size-dropdown",
                                options=[
                                    {"label": f"{size}B", "value": size}
                                    for size in [128, 1024, 10240]
                                ],
                                value=128,
                                style={
                                    "fontWeight": "bold",
                                    "width": "100%",
                                    "padding": "8px",
                                    "borderRadius": "8px",
                                },
                            ),
                        ]
                    ),
                ],
            ),
            html.Div(
                style={"display": "flex", "gap": "20px", "marginBottom": "30px"},
                children=[
                    html.Button(
                        "Simulate",
                        id="simulate-btn",
                        n_clicks=0,
                        style={
                            **button_style,
                            "backgroundColor": "#4CAF50",
                            "color": "white",
                            ":hover": {"backgroundColor": "#45a049"},
                        },
                    ),
                    html.Button(
                        "Clear Data",
                        id="clear-btn",
                        n_clicks=0,
                        style={
                            **button_style,
                            "backgroundColor": "#f44336",
                            "color": "white",
                        },
                    ),
                ],
            ),
            html.Button(
                "Calculate Averages",
                id="average-btn",
                n_clicks=0,
                style={**button_style, "backgroundColor": "#008CBA", "color": "white"},
            ),
            html.Div(
                id="loading-wrapper",
                style={
                    "display": "grid",
                    "gridTemplateColumns": "1fr 1fr",
                    "gap": "20px",
                },
                children=[
                    dcc.Loading(
                        id="loading-enc-time",
                        type="circle",
                        children=[dcc.Graph(id="encryption-time-graph")],
                    ),
                    dcc.Loading(
                        id="loading-dec-time",
                        type="circle",
                        children=[dcc.Graph(id="decryption-time-graph")],
                    ),
                    dcc.Loading(
                        id="loading-cpu",
                        type="circle",
                        children=[dcc.Graph(id="cpu-usage-graph")],
                    ),
                    dcc.Loading(
                        id="loading-mem",
                        type="circle",
                        children=[dcc.Graph(id="memory-usage-graph")],
                    ),
                ],
            ),
        ],
    )

    


# # Chat Layout
# def create_chat_layout():
#     return html.Div(
#         create_chat_layout(),
#     )


# Main Layout with Tabs
app.layout = html.Div(
    [
        dcc.Tabs(
            id="tabs",
            value="visualizer-tab",
            children=[
                dcc.Tab(
                    label="Encryption Visualizer",
                    value="visualizer-tab",
                    children=create_visualizer_layout(),
                ),
                dcc.Tab(
                    label="Group Chat",
                    value="chat-tab",
                    children=create_chat_layout(),
                ),
            ],
        )
    ]
)

@app.callback(
    [Output("encryption-time-graph", "figure"),
     Output("decryption-time-graph", "figure"),
     Output("cpu-usage-graph", "figure"),
     Output("memory-usage-graph", "figure")],
    [Input("simulate-btn", "n_clicks"),
    Input("clear-btn", "n_clicks"),
    Input("xaxis-radio", "value"),
    Input("average-btn", "n_clicks")],
    [State("algorithm-checklist", "value"),
    State("group-size-dropdown", "value"),
    State("message-size-dropdown", "value")]
)
def update_graphs(simulate_clicks, clear_clicks, xaxis_choice, average_clicks, algorithms, group_size, message_size):
    ctx = callback_context
    if not ctx.triggered:
        return {}, {}, {}, {}

    triggered_id = ctx.triggered[0]["prop_id"].split(".")[0]

    if triggered_id == "clear-btn":
        if os.path.exists(DataLogger.LOG_FILE):
            with open(DataLogger.LOG_FILE, 'r') as file:
                lines = file.readlines()
                header = lines[0]
            with open(DataLogger.LOG_FILE, 'w') as file:
                file.write(header)
        return {}, {}, {}, {}

    elif triggered_id == "simulate-btn":
        for algo in algorithms:
            enc_manager = EncryptionManager(algo)
            enc_manager.run_test(group_size, message_size)

    df = DataLogger.load_data()
    if df.empty:
         return {}, {}, {}, {}
    

    if triggered_id == "average-btn":
        group_cols = ["Algorithm", "Group Size", "Message Size"]
        
        # Group the data and calculate the mean of numeric columns
        averaged_df = df.groupby(group_cols, as_index=False).mean(numeric_only=True)
        
        # Clear the log file but keep the header
        if os.path.exists(DataLogger.LOG_FILE):
            with open(DataLogger.LOG_FILE, 'r') as file:
                header = file.readline()
            with open(DataLogger.LOG_FILE, 'w') as file:
                file.write(header)

        # Iterate through each unique algorithm
        for algo in averaged_df["Algorithm"].unique():
            for group_size in averaged_df["Group Size"].unique():
                # Filter for the specific algorithm and group size
                row = averaged_df[(averaged_df["Algorithm"] == algo) & (averaged_df["Group Size"] == group_size)]
                
                if not row.empty:
                    row = row.iloc[0]  # Get the first (and only) row for this algorithm-group_size combination
                    
                    # Log the result (adjust the parameters as needed)
                    DataLogger.log_result(
                        row["Algorithm"],
                        int(row["Group Size"]),
                        int(row["Message Size"]),  # You can use the 'Message Size' column or calculate an average
                        row["Encryption Time (ms)"],
                        row["Decryption Time (ms)"],
                        row["Message Overhead (bytes)"]
                    )
        df =  averaged_df.copy()  # Use the averaged DataFrame for plotting
        


    x_col = xaxis_choice
    enc_time_data = []
    dec_time_data = []
    cpu_usage_data = []
    memory_usage_data = []

    for algo in algorithms:
        algo_df = df[df["Algorithm"] == algo]

        # FIX: Sort values by the selected x-axis (Group Size or Message Size)
        algo_df = algo_df.sort_values(by=x_col)

        enc_time_data.append(
            {"x": algo_df[x_col], "y": algo_df["Encryption Time (ms)"], "type": "scatter", "mode": "lines+markers", "name": f"{algo} - Encryption Time"}
        )

        dec_time_data.append(
            {"x": algo_df[x_col], "y": algo_df["Decryption Time (ms)"], "type": "scatter", "mode": "lines+markers", "name": f"{algo} - Decryption Time"}
        )

        cpu_usage_data.append(
            {"x": algo_df[x_col], "y": algo_df["CPU Usage (%)"], "type": "scatter", "mode": "lines+markers", "name": f"{algo} - CPU Usage"}
        )

        memory_usage_data.append(
            {"x": algo_df[x_col], "y": algo_df["Memory Usage (%)"], "type": "scatter", "mode": "lines+markers", "name": f"{algo} - Memory Usage"}
        )


    fig_enc_time = {
    "data": enc_time_data,
    "layout": {
        "title": {
        "text": f"Encryption Time vs {x_col}",
        "font": {"size": 24, "family": "Arial, sans-serif", "color": "#333"}
    },
        "xaxis": {"title": x_col},
        "yaxis": {"title": "Time (ms)"},
        "plot_bgcolor": "#f9f9f9",
        "paper_bgcolor": "#ffffff",
        "legend": {"orientation": "h", "x": 0, "y": -0.2},
        "titlefont": {"size": 24, "family": "Arial, sans-serif", "color": "#333"},
        "margin": {"t": 150, "b": 40, "l": 50, "r": 50},  # Added top margin for title space
    }
}

    fig_dec_time = {
        "data": dec_time_data,
        "layout": {
            "title": { 
            "text":   f"Decryption Time vs {x_col}", 
            "font": {"size": 24, "family": "Arial, sans-serif", "color": "#333"}
            },
            "xaxis": {"title": x_col},
            "yaxis": {"title": "Time (ms)"},
            "plot_bgcolor": "#f9f9f9",
            "paper_bgcolor": "#ffffff",
            "legend": {"orientation": "h", "x": 0, "y": -0.2},
            "titlefont": {"size": 24, "family": "Arial, sans-serif", "color": "#333"},
            "margin": {"t": 150, "b": 40, "l": 50, "r": 50},  # Added top margin for title space
        }
    }

    fig_cpu = {
        "data": cpu_usage_data,
        "layout": {
            "title": {
                "text": f"CPU Usage vs {x_col}",
                "font": {"size": 24, "family": "Arial, sans-serif", "color": "#333"}
            },
            "xaxis": {"title": x_col},
            "yaxis": {"title": "Usage (%)"},
            "plot_bgcolor": "#f9f9f9",
            "paper_bgcolor": "#ffffff",
            "legend": {"orientation": "h", "x": 0, "y": -0.2},
            "titlefont": {"size": 24, "family": "Arial, sans-serif", "color": "#333"},
            "margin": {"t": 150, "b": 40, "l": 50, "r": 50},  # Added top margin for title space
        }
    }

    fig_mem = {
        "data": memory_usage_data,
        "layout": {
            "title":{ 
                "text":f"Memory Usage vs {x_col}",
                "font": {"size": 24, "family": "Arial, sans-serif", "color": "#333"}
            },
            "xaxis": {"title": x_col},
            "yaxis": {"title": "Usage (%)"},
            "plot_bgcolor": "#f9f9f9",
            "paper_bgcolor": "#ffffff",
            "legend": {"orientation": "h", "x": 0, "y": -0.2},
            "titlefont": {"size": 24, "family": "Arial, sans-serif", "color": "#333"},
            "margin": {"t": 150, "b": 40, "l": 50, "r": 50},  # Added top margin for title space
        }
    }
    
    return fig_enc_time, fig_dec_time, fig_cpu, fig_mem

@app.callback(
    [Output("user1-status", "children"),
     Output("user2-status", "children"),
     Output("user1-chat-box", "children"),
     Output("user2-chat-box", "children")],
    [Input("user1-login-btn", "n_clicks"),
     Input("user2-login-btn", "n_clicks"),
     Input("send-btn", "n_clicks")],
    [State("user1-username", "value"),
     State("user1-password", "value"),
     State("user2-username", "value"),
     State("user2-password", "value"),
     State("user1-message", "value"),
     State("group-size-dropdown", "value")]
)
def handle_user_input(user1_login_clicks, user2_login_clicks, send_clicks, user1_username, user1_password, user2_username, user2_password, user1_message, group_size):
    triggered_id = dash.callback_context.triggered[0]['prop_id'].split('.')[0]

    # User login logic
    user1_status = "Logged in as User 1"
    user2_status = "Logged in as User 2"
    chat_box_user1 = "User 1: Ready to send messages"
    chat_box_user2 = "User 2: Waiting for messages"

    if triggered_id == "user1-login-btn" and user1_username and user1_password:
        # Simulate user 1 login logic
        user1_status = f"User 1 logged in as {user1_username}"
        chat_box_user1 = "User 1: Ready to send messages"
    elif triggered_id == "user2-login-btn" and user2_username and user2_password:
        # Simulate user 2 login logic
        user2_status = f"User 2 logged in as {user2_username}"
        chat_box_user2 = "User 2: Waiting for messages"

    # Handle message sending
    if triggered_id == "send-btn" and user1_message:
        # Simulate sending a message
        chat_box_user1 += f"\nUser 1 (Group {group_size}): {user1_message}"
        chat_box_user2 += f"\nUser 2 (Group {group_size}): {user1_message}"

    return user1_status, user2_status, chat_box_user1, chat_box_user2

if __name__ == "__main__":
    app.run(debug=True)