import csv
import time
from dash import Dash, callback, dcc, html, callback_context
import dash
from dash.dependencies import Input, Output, State
import os
import pandas as pd
from benchmark1.logger import DataLogger
from benchmark1.simulationRunner import EncryptionManager
from benchmark1.rekeyRunner import RekeyManager
from simulation import users
from ui import chat
from ui.chat import create_chat_layout
from ui.chat import group_messages
DataLogger.init_csv()

app = Dash(__name__)
app.title = "Encryption Benchmark Visualizer"

# Global dictionary to store persistent managers
persistent_managers = {}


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
                                    {"label": "Ratchet Tree", "value": "RatchetTree"},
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
                    dcc.Loading(
                        id="loading-total-time",
                        type="circle",
                        children=[dcc.Graph(id="total-time-graph")],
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


# Main Layout without tabs
app.layout = html.Div(
    [
        # dcc.Tabs(
        #     id="tabs",
        #     value="visualizer-tab",
        #     children=[
        #         dcc.Tab(
        #             label="Encryption Visualizer",
        #             value="visualizer-tab",
        #             children=create_visualizer_layout(),
        #         ),
        #         dcc.Tab(
        #             label="Group Chat",
        #             value="chat-tab",
        #             children=create_chat_layout(),
        #         ),
        #     ],
        # )
        create_visualizer_layout(),
        create_chat_layout(),
    ]
)

# Reset RekeyManager when group size changes
@app.callback(
    Output("rekey-time-output", "children", allow_duplicate=True),
    Input("group-size-dropdown", "value"),
    State("algorithm-checklist", "value"),
    prevent_initial_call=True
)
def reset_managers_on_group_change(group_size, algorithms):
    print(f"[INFO] Group size changed to {group_size}, resetting managers...")
    for algo in algorithms:
        key = f"{algo}_{group_size}"
        if key in persistent_managers:
            print(f"[INFO] Deleting existing RekeyManager for {key}")
            del persistent_managers[key]
    return ""


@app.callback(
    [Output("encryption-time-graph", "figure"),
     Output("decryption-time-graph", "figure"),
     Output("cpu-usage-graph", "figure"),
     Output("memory-usage-graph", "figure")],
     Output("total-time-graph", "figure"),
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
        return {}, {}, {}, {}, {}

    triggered_id = ctx.triggered[0]["prop_id"].split(".")[0]

    if triggered_id == "clear-btn":
        if os.path.exists(DataLogger.LOG_FILE):
            with open(DataLogger.LOG_FILE, 'r') as file:
                lines = file.readlines()
                header = lines[0]
            with open(DataLogger.LOG_FILE, 'w') as file:
                file.write(header)
        return {}, {}, {}, {},{}

    elif triggered_id == "simulate-btn":
        for algo in algorithms:
            enc_manager = EncryptionManager(algo)
            enc_manager.run_test(group_size, message_size)

    df = DataLogger.load_data()
    if df.empty:
         return {}, {}, {}, {}, {}, {}, {}
    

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
                        row["CPU Usage (%)"],
                        row["Memory Usage (%)"],
                        row["Message Overhead (bytes)"],
                        row["Total Time (ms)"]
                    )
        df =  averaged_df.copy()  # Use the averaged DataFrame for plotting
        


    x_col = xaxis_choice
    enc_time_data = []
    dec_time_data = []
    cpu_usage_data = []
    memory_usage_data = []
    total_time_data = []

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

        total_time_data.append(
            {
                "x": algo_df[x_col],
                "y": algo_df["Total Time (ms)"],
                "type": "scatter",
                "mode": "lines+markers",
                "name": f"{algo} - Total Time"
            }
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

    fig_total_time = {
        "data": total_time_data,
        "layout": {
            "title": {
                "text": f"Total Time vs {x_col}",
                "font": {"size": 24, "family": "Arial, sans-serif", "color": "#333"}
            },
            "xaxis": {"title": x_col},
            "yaxis": {"title": "Time (ms)"},
            "plot_bgcolor": "#f9f9f9",
            "paper_bgcolor": "#ffffff",
            "legend": {"orientation": "h", "x": 0, "y": -0.2},
            "titlefont": {"size": 24, "family": "Arial, sans-serif", "color": "#333"},
            "margin": {"t": 150, "b": 40, "l": 50, "r": 50},
        }
    }
    
    return fig_enc_time, fig_dec_time, fig_cpu, fig_mem, fig_total_time

def get_or_create_manager(algo, group_size):
    key = f"{algo}_{group_size}"
    if key not in persistent_managers:
        print(f"[INFO] Creating new RekeyManager for {key}")
        persistent_managers[key] = RekeyManager(algo)
        persistent_managers[key].initialize_group(group_size)
    else:
        print(f"[INFO] Using existing RekeyManager for {key}")
    return persistent_managers[key]


@app.callback(
    [Output("user1-chat-box", "children"),
     Output("user2-chat-box", "children"),
     Output("rekey-time-output", "children"),
     Output("enc-time-output", "children"),
     Output("dec-time-output", "children"),
     Output("overhead-output", "children")],
    [Input("send-btn", "n_clicks"),
     Input("add-user-btn", "n_clicks"),
     Input("remove-user-btn", "n_clicks"),
     Input("clear-users-btn", "n_clicks")],
    [State("user1-message", "value"),
     State("group-size-dropdown", "value"),
     State("algorithm-checklist", "value")]
)



def handle_message_send(send_clicks, add_user_click, remove_user_click, clear_users_click, user1_message, group_size, algorithms):
    ctx = callback_context
    if not ctx.triggered:
        return dash.no_update, dash.no_update, dash.no_update, dash.no_update, dash.no_update, dash.no_update
    trigger_id = ctx.triggered_id
    group_users = users.load_group_users()

    # Ensure group is initialized
    group_size_str = str(group_size)
    if group_size_str not in group_users:
        group_users[group_size_str] = ["User 1", "User 2"]
        users.save_group_users(group_users)

    if trigger_id == "add-user-btn":
        rekey_times = []
        current_size = len(group_users[group_size_str])
        
        
        for algo in algorithms:
            manager = get_or_create_manager(algo, group_size)
            elapsed = manager.add_user(len(group_users[group_size_str]))
            rekey_times.append(f"{algo} rekey time: {elapsed:.2f} ms")
        
        # Update UI state after all operations
        new_user = f"User {current_size + 1}"
        group_users[group_size_str].append(new_user)
        users.save_group_users(group_users)

        return dash.no_update, dash.no_update, "\n".join(rekey_times), dash.no_update, dash.no_update, dash.no_update
    
    elif trigger_id == "remove-user-btn":
        rekey_times = []
        
        current_size = len(group_users[group_size_str])
        if current_size > 2:
            original_size = current_size
            removed_user = group_users[group_size_str].pop()

            for algo in algorithms:
                manager = get_or_create_manager(algo, group_size)
                elapsed = manager.remove_user(original_size)
                rekey_times.append(f"{algo} rekey time:  {elapsed:.2f} ms")

            users.save_group_users(group_users)
        return dash.no_update, dash.no_update, "\n".join(rekey_times), dash.no_update, dash.no_update, dash.no_update
    elif trigger_id == "clear-users-btn":
        rekey_times = []

        # Generate correct list of users based on the dropdown group size
        full_user_list = [f"User {i+1}" for i in range(group_size)]
        group_users[group_size_str] = full_user_list
        users.save_group_users(group_users)

        # Delete existing manager instance if needed
        for algo in algorithms:
            key = f"{algo}_{group_size}"
            if key in persistent_managers:
                del persistent_managers[key]

            # Create new manager and re-initialize with full group
            manager = get_or_create_manager(algo, group_size)
            elapsed = manager.add_user(len(full_user_list))  # Reinitialize timing
            rekey_times.append(f"{algo} rekey time:  {elapsed:.2f} ms")

        return dash.no_update, dash.no_update, "\n".join(rekey_times), dash.no_update, dash.no_update, dash.no_update

    elif trigger_id == "send-btn" and user1_message:
        # Run the test on the user input message
        group_size_str = str(group_size)
        current_users = group_users[group_size_str]

        sender_id = 0
        sender_name = current_users[sender_id]

        enc_times = []
        dec_times = []
        overheads = []

        for algo in algorithms:
            print(f"[DEBUG] Selected algorithm for encryption: {algo}")
            encryption_manager = RekeyManager(algo)
            enc_time, dec_time, overhead = encryption_manager.run_test2(group_size, len(user1_message), user1_message)
            print(f"[{algo}] Enc time: {enc_time:.2f} ms, Dec time: {dec_time:.2f} ms, Overhead: {overhead:.2f} bytes")
            enc_times.append(f"{algo} - Avg Encryption Time: {enc_time:.2f} ms")
            dec_times.append(f"{algo} - Avg Decryption Time: {dec_time:.2f} ms")
            overheads.append(f"{algo} - Avg Overhead: {overhead:.2f} bytes")
            
        group_messages[group_size].append(f"User 1 (Group {group_size}): {user1_message}")
        group_messages[group_size].append(f"User 2 (Group {group_size}): {user1_message}")

        user1_chat_box = [html.Div(msg) for msg in group_messages[group_size] if sender_name in msg]
        user2_chat_box = [html.Div(msg) for msg in group_messages[group_size] if sender_name in msg]

        print(enc_times)
        print(dec_times)

        return user1_chat_box, user2_chat_box, dash.no_update, "\n".join(enc_times), "\n".join(dec_times), "\n".join(overheads)

    return dash.no_update, dash.no_update, dash.no_update, dash.no_update, dash.no_update, dash.no_update

if __name__ == "__main__":
    app.run(debug=True)