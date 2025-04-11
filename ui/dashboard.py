from dash import Dash, callback, dcc, html, callback_context
from dash.dependencies import Input, Output, State
import os
import pandas as pd
from benchmark.logger import DataLogger
from benchmark.runner import EncryptionManager

DataLogger.init_csv()

app = Dash(__name__)
app.title = "Encryption Benchmark Visualizer"

app.layout = html.Div(
    style={
        "fontFamily": "Times New Roman",
        "margin": "10px",
        "padding": "20px",
        "borderRadius": "10px",
        "backgroundColor": "#84a9e8",
    },
    children=[
        html.H1("🔐 Encryption Performance Visualizer", 
                style={"textAlign": "center",
                       "color": "#333", "fontSize": "40px", "marginBottom": "20px",
                       "fontWeight": "bold"}),

        html.Div(
            style={"display": "grid", "gridTemplateColumns": "1fr 1fr", "gap": "20px", "marginBottom": "30px"},
            children=[
                html.Div([
                    html.Label("Select Algorithm:", style={"fontWeight": "bold", 
                                                           "marginBottom": "10px",
                                                           "fontSize": "30px"}),
                    dcc.Checklist(
                    id="algorithm-checklist",
                    options=[
                        {"label": "AES-GCM", "value": "AES-GCM"},
                        {"label": "Double Ratchet", "value": "Double Ratchet"},
                        {"label": "Hybrid (AES+RSA)", "value": "Hybrid"},
                        {"label": "TreeKEM", "value": "TreeKEM"}
                    ],
                    value=["AES-GCM"],  # default selection
                    labelStyle={"display": "block"},
                       style={
                           "fontWeight": "bold",
                           "marginBottom": "10px",
                           "fontSize": "20px",
                           "padding": "20px",  # Increased padding
                           "width": "300px",  # Increased width
                       }
                    ),
                ]),
                html.Div([
                    html.Label("Graph X-Axis:", style={"fontWeight": "bold",
                                                           "marginBottom": "10px",
                                                           "fontSize": "30px"}),
                    dcc.RadioItems(
                        id="xaxis-radio",
                        options=[
                            {"label": "Group Size", "value": "Group Size"},
                            {"label": "Message Size", "value": "Message Size"}
                        ],
                        value="Group Size",
                        labelStyle={"display": "block"},
                        style={"padding": "10px", 
                               "fontWeight": "bold", 
                               "marginBottom": "10px",
                               "fontSize": "20px"}
                    )
                ])
            ]
        ),

        html.Div(
            style={"display": "flex", "gap": "20px", "marginBottom": "20px"},
            children=[
                html.Div([
                    html.Label("Group Size:", style={"fontWeight": "bold", 
                                                     "marginBottom": "10px",
                                                           "fontSize": "25px"}),
                    dcc.Dropdown(
                        id="group-size-dropdown",
                        options=[{"label": str(size), "value": size} for size in [5, 50, 100, 1000, 10000]],
                        value=5,
                        style={"width": "200px"}
                    ),
                ]),
                html.Div([
                    html.Label("Message Size (Bytes):", style={"fontWeight": "bold", 
                                                               "marginBottom": "10px",
                                                           "fontSize": "25px",}),
                    dcc.Dropdown(
                        id="message-size-dropdown",
                        options=[{"label": f"{size}B", "value": size} for size in [128, 1024, 10240]],
                        value=128,
                        style={"width": "200px"}
                    ),
                ]),
            ]
        ),

        html.Div(
            style={"display": "flex", "gap": "20px", "marginBottom": "30px"},
            children=[
                html.Button("🚀 Simulate", id="simulate-btn", n_clicks=0, style={
                    "backgroundColor": "#4CAF50", "color": "white", "padding": "10px 20px",
                    "border": "none", "borderRadius": "5px", "cursor": "pointer"
                }),
                html.Button("🧹 Clear Data", id="clear-btn", n_clicks=0, style={
                    "backgroundColor": "#f44336", "color": "white", "padding": "10px 20px",
                    "border": "none", "borderRadius": "5px", "cursor": "pointer"
                })
            ]
        ),

        dcc.Loading(
            type="circle",
            children=[
                dcc.Graph(id="encryption-time-graph"),
                dcc.Graph(id="decryption-time-graph"),
                dcc.Graph(id="cpu-usage-graph"),
                dcc.Graph(id="memory-usage-graph")
            ]
        )
    ]
)


@callback(
    [Output("encryption-time-graph", "figure"),
     Output("decryption-time-graph", "figure"),
     Output("cpu-usage-graph", "figure"),
     Output("memory-usage-graph", "figure")],
    [Input("simulate-btn", "n_clicks"),
    Input("clear-btn", "n_clicks"),
    Input("xaxis-radio", "value")],
    [State("algorithm-checklist", "value"),
    State("group-size-dropdown", "value"),
    State("message-size-dropdown", "value")]

)
def update_graphs(simulate_clicks, clear_clicks, xaxis_choice, algorithms, group_size, message_size):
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

    x_col = xaxis_choice
    enc_time_data = []
    dec_time_data = []
    cpu_usage_data = []
    memory_usage_data = []

    for algo in algorithms:
        algo_df = df[df["Algorithm"] == algo]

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
        "title": f"⏱️ Encryption Time vs {x_col}",
        "xaxis": {"title": x_col},
        "yaxis": {"title": "Time (ms)"},
        "plot_bgcolor": "#f9f9f9",
        "paper_bgcolor": "#ffffff",
        "legend": {"orientation": "h", "x": 0, "y": -0.2},
        "titlefont": {"size": 24, "family": "Arial, sans-serif", "color": "#333"},
        "margin": {"t": 100, "b": 40, "l": 50, "r": 50},  # Added top margin for title space
    }
}

    fig_dec_time = {
        "data": dec_time_data,
        "layout": {
            "title": f"⏱️ Decryption Time vs {x_col}",
            "xaxis": {"title": x_col},
            "yaxis": {"title": "Time (ms)"},
            "plot_bgcolor": "#f9f9f9",
            "paper_bgcolor": "#ffffff",
            "legend": {"orientation": "h", "x": 0, "y": -0.2},
            "titlefont": {"size": 24, "family": "Arial, sans-serif", "color": "#333"},
            "margin": {"t": 100, "b": 40, "l": 50, "r": 50},  # Added top margin for title space
        }
    }

    fig_cpu = {
        "data": cpu_usage_data,
        "layout": {
            "title": f"🧠 CPU Usage vs {x_col}",
            "xaxis": {"title": x_col},
            "yaxis": {"title": "Usage (%)"},
            "plot_bgcolor": "#f9f9f9",
            "paper_bgcolor": "#ffffff",
            "legend": {"orientation": "h", "x": 0, "y": -0.2},
            "titlefont": {"size": 24, "family": "Arial, sans-serif", "color": "#333"},
            "margin": {"t": 100, "b": 40, "l": 50, "r": 50},  # Added top margin for title space
        }
    }

    fig_mem = {
        "data": memory_usage_data,
        "layout": {
            "title": f"🧠 Memory Usage vs {x_col}",
            "xaxis": {"title": x_col},
            "yaxis": {"title": "Usage (%)"},
            "plot_bgcolor": "#f9f9f9",
            "paper_bgcolor": "#ffffff",
            "legend": {"orientation": "h", "x": 0, "y": -0.2},
            "titlefont": {"size": 24, "family": "Arial, sans-serif", "color": "#333"},
            "margin": {"t": 100, "b": 40, "l": 50, "r": 50},  # Added top margin for title space
        }
    }


    return fig_enc_time, fig_dec_time, fig_cpu, fig_mem


if __name__ == "__main__":
    app.run(debug=True)
