from dash import dcc, html, Input, Output, State
import json

def create_chat_layout():
    return html.Div([
        html.H2("🔐 Group Chat Simulation"),

        # Group Selection Dropdown
        html.Div([
            html.Label("Select Group Size:"),
            dcc.Dropdown(
                id="group-size-dropdown",
                options=[
                    {"label": "10 Users", "value": 10},
                    {"label": "50 Users", "value": 50},
                    {"label": "100 Users", "value": 100},
                    {"label": "1000 Users", "value": 1000},
                    {"label": "10000 Users", "value": 10000},
                ],
                value=10,
                style={"width": "200px"}
            )
        ], style={"marginBottom": "30px"}),

        html.Div([
            # User 1 Panel (Sender)
            html.Div([
                html.H4("User 1 (Sender)"),
                dcc.Input(id="user1-username", type="text", placeholder="Username"),
                dcc.Input(id="user1-password", type="password", placeholder="Password"),
                html.Button("Login / Register", id="user1-login-btn"),
                html.Div(id="user1-status", style={"marginTop": "10px", "color": "green"}),
                html.Hr(),
                html.Div(id="user1-chat-box", children="Chat output here...", style={"border": "1px solid #ccc", "padding": "10px"}),
                dcc.Input(id="user1-message", type="text", placeholder="Type a message...", style={"width": "100%"}),
                html.Button("Send", id="send-btn", style={"marginTop": "10px"}),
            ], style={"width": "45%", "display": "inline-block", "verticalAlign": "top", "padding": "20px"}),

            # User 2 Panel (Receiver)
            html.Div([
                html.H4("User 2 (Receiver)"),
                dcc.Input(id="user2-username", type="text", placeholder="Username"),
                dcc.Input(id="user2-password", type="password", placeholder="Password"),
                html.Button("Login / Register", id="user2-login-btn"),
                html.Div(id="user2-status", style={"marginTop": "10px", "color": "green"}),
                html.Hr(),
                html.Div(id="user2-chat-box", children="Incoming messages...", style={"border": "1px solid #ccc", "padding": "10px"})
            ], style={"width": "45%", "display": "inline-block", "verticalAlign": "top", "padding": "20px"}),
        ])
    ], style={"padding": "40px"})