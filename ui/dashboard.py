import csv
import os
import time

import dash
import pandas as pd
from dash import Dash, callback_context, dcc, html
from dash.dependencies import Input, Output, State

from benchmark.logger import DataLogger
from benchmark.runner import EncryptionManager
from simulation import users
from ui.chat import create_chat_layout, group_messages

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
    "fontWeight": "bold",
}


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
                                value=["AES-GCM"],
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
                                options=[{"label": str(s), "value": s} for s in [5, 50, 100, 1000, 10000]],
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
                                options=[{"label": f"{b}B", "value": b} for b in [128, 1024, 10240]],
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
                        style={**button_style, "backgroundColor": "#4CAF50", "color": "white"},
                    ),
                    html.Button(
                        "Clear Data",
                        id="clear-btn",
                        n_clicks=0,
                        style={**button_style, "backgroundColor": "#f44336", "color": "white"},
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
                    dcc.Loading(id="loading-enc-time", type="circle", children=[dcc.Graph(id="encryption-time-graph")]),
                    dcc.Loading(id="loading-dec-time", type="circle", children=[dcc.Graph(id="decryption-time-graph")]),
                    dcc.Loading(id="loading-cpu", type="circle", children=[dcc.Graph(id="cpu-usage-graph")]),
                    dcc.Loading(id="loading-mem", type="circle", children=[dcc.Graph(id="memory-usage-graph")]),
                ],
            ),
        ],
    )


app.layout = html.Div([create_visualizer_layout(), create_chat_layout()])


@app.callback(
    [
        Output("encryption-time-graph", "figure"),
        Output("decryption-time-graph", "figure"),
        Output("cpu-usage-graph", "figure"),
        Output("memory-usage-graph", "figure"),
    ],
    [
        Input("simulate-btn", "n_clicks"),
        Input("clear-btn", "n_clicks"),
        Input("xaxis-radio", "value"),
        Input("average-btn", "n_clicks"),
    ],
    [
        State("algorithm-checklist", "value"),
        State("group-size-dropdown", "value"),
        State("message-size-dropdown", "value"),
    ],
)
def update_graphs(simulate_clicks, clear_clicks, xaxis_choice, average_clicks, algorithms, group_size, message_size):
    ctx = callback_context
    if not ctx.triggered:
        return {}, {}, {}, {}

    trig = ctx.triggered[0]["prop_id"].split(".")[0]

    if trig == "clear-btn":
        if os.path.exists(DataLogger.LOG_FILE):
            with open(DataLogger.LOG_FILE, "r") as f:
                header = f.readline()
            with open(DataLogger.LOG_FILE, "w") as f:
                f.write(header)
        return {}, {}, {}, {}

    if trig == "simulate-btn":
        for algo in algorithms:
            EncryptionManager(algo).run_test(group_size, message_size)

    df = DataLogger.load_data()
    if df.empty:
        return {}, {}, {}, {}

    if trig == "average-btn":
        cols = ["Algorithm", "Group Size", "Message Size"]
        avg_df = df.groupby(cols, as_index=False).mean(numeric_only=True)

        if os.path.exists(DataLogger.LOG_FILE):
            with open(DataLogger.LOG_FILE, "r") as f:
                header = f.readline()
            with open(DataLogger.LOG_FILE, "w") as f:
                f.write(header)

        for _, row in avg_df.iterrows():
            DataLogger.log_result(
                row["Algorithm"],
                int(row["Group Size"]),
                int(row["Message Size"]),
                row["Encryption Time (ms)"],
                row["Decryption Time (ms)"],
                row["Message Overhead (bytes)"],
            )
        df = avg_df.copy()

    x = xaxis_choice
    figs = {"enc": [], "dec": [], "cpu": [], "mem": []}

    for algo in algorithms:
        a_df = df[df["Algorithm"] == algo].sort_values(by=x)
        figs["enc"].append({"x": a_df[x], "y": a_df["Encryption Time (ms)"], "type": "scatter", "mode": "lines+markers", "name": algo})
        figs["dec"].append({"x": a_df[x], "y": a_df["Decryption Time (ms)"], "type": "scatter", "mode": "lines+markers", "name": algo})
        figs["cpu"].append({"x": a_df[x], "y": a_df["CPU Usage (%)"], "type": "scatter", "mode": "lines+markers", "name": algo})
        figs["mem"].append({"x": a_df[x], "y": a_df["Memory Usage (%)"], "type": "scatter", "mode": "lines+markers", "name": algo})

    def base(title, ylab):
        return {
            "xaxis": {"title": x},
            "yaxis": {"title": ylab},
            "plot_bgcolor": "#f9f9f9",
            "paper_bgcolor": "#ffffff",
            "legend": {"orientation": "h", "x": 0, "y": -0.2},
            "margin": {"t": 150, "b": 40, "l": 50, "r": 50},
            "title": {"text": f"{title} vs {x}", "font": {"size": 24, "family": "Arial, sans-serif", "color": "#333"}},
        }

    fig_enc = {"data": figs["enc"], "layout": base("Encryption Time", "Time (ms)")}
    fig_dec = {"data": figs["dec"], "layout": base("Decryption Time", "Time (ms)")}
    fig_cpu = {"data": figs["cpu"], "layout": base("CPU Usage", "Usage (%)")}
    fig_mem = {"data": figs["mem"], "layout": base("Memory Usage", "Usage (%)")}

    return fig_enc, fig_dec, fig_cpu, fig_mem


@app.callback(
    [
        Output("user1-chat-box", "children"),
        Output("user2-chat-box", "children"),
        Output("rekey-time-output", "children"),
        Output("enc-time-output", "children"),
        Output("dec-time-output", "children"),
        Output("overhead-output", "children"),
    ],
    [
        Input("send-btn", "n_clicks"),
        Input("add-user-btn", "n_clicks"),
        Input("remove-user-btn", "n_clicks"),
        Input("clear-users-btn", "n_clicks"),
    ],
    [
        State("user1-message", "value"),
        State("group-size-dropdown", "value"),
        State("algorithm-checklist", "value"),
    ],
)
def handle_message_send(send_c, add_c, rem_c, clear_c, msg, g_size, algos):
    ctx = callback_context
    if not ctx.triggered:
        return (dash.no_update,) * 6

    trig = ctx.triggered_id
    g_users = users.load_group_users()
    g_str = str(g_size)

    if g_str not in g_users:
        g_users[g_str] = ["User 1", "User 2"]
        users.save_group_users(g_users)

    # ---------------- add user ----------------
    if trig == "add-user-btn":
        rk = []
        new = f"User {len(g_users[g_str]) + 1}"
        g_users[g_str].append(new)
        users.save_group_users(g_users)
        for a in algos:
            t = EncryptionManager(a).add_user(len(g_users[g_str]))
            rk.append(f"{a} rekey time: {t:.2f} ms")
        return (dash.no_update, dash.no_update, "\n".join(rk), dash.no_update, dash.no_update, dash.no_update)

    # -------------- remove user --------------
    if trig == "remove-user-btn":
        rk = []
        cur = len(g_users[g_str])
        if cur > 2:
            rem_user = g_users[g_str].pop()
            users.save_group_users(g_users)
            for a in algos:
                t = EncryptionManager(a).remove_user(cur)
                rk.append(f"{a} rekey time: {t:.2f} ms")
        return (dash.no_update, dash.no_update, "\n".join(rk), dash.no_update, dash.no_update, dash.no_update)

    # -------------- clear users --------------
    if trig == "clear-users-btn":
        rk = []
        removed_user = None
        while len(g_users[g_str]) > 2:
            removed_user = g_users[g_str].pop()
        users.save_group_users(g_users)
        for a in algos:
            t = EncryptionManager(a).add_user(len(g_users[g_str]))
            rk.append(f"{a} rekey time: {t:.2f} ms")
        return (dash.no_update, dash.no_update, "\n".join(rk), dash.no_update, dash.no_update, dash.no_update)

    # ---------------- send msg ---------------
    if trig == "send-btn" and msg:
        enc_l, dec_l, ov_l = [], [], []
        for a in algos:
            e, d, o = EncryptionManager(a).run_test2(g_size, len(msg), msg)
            enc_l.append(f"{a} - Avg Encryption Time: {e:.2f} ms")
            dec_l.append(f"{a} - Avg Decryption Time: {d:.2f} ms")
            ov_l.append(f"{a} - Avg Overhead: {o:.2f} bytes")

        group_messages[g_size].append(f"User 1 (Group {g_size}): {msg}")
        group_messages[g_size].append(f"User 2 (Group {g_size}): {msg}")

        # show only newest two messages (fix spam)
        user1_box = [html.Div(group_messages[g_size][-2])]
        user2_box = [html.Div(group_messages[g_size][-1])]

        return user1_box, user2_box, dash.no_update, "\n".join(enc_l), "\n".join(dec_l), "\n".join(ov_l)

    return (dash.no_update,) * 6


if __name__ == "__main__":
    app.run(debug=True)
