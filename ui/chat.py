from dash import dcc, html, Input, Output, State
import json



group_users = {5: ["User 1", "User 2"], 50: ["User 1", "User 2"], 100: ["User 1", "User 2"],
               1000: ["User 1", "User 2"], 10000: ["User 1", "User 2"]}



# Store messages for each group size
group_messages = {5: [], 50: [], 100: [], 1000: [], 10000: []}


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


def create_chat_layout():
    return html.Div([
        html.H2("Group Chat Simulation"),

        html.Button(
                        "Add User",
                        id="add-user-btn",
                        n_clicks=0,
                        style={
                            **button_style,
                            "backgroundColor": "#4CAF50",
                            "color": "white",
                            ":hover": {"backgroundColor": "#45a049"},
                        },
                    ),
        html.Button(
                        "Remove User",
                        id="remove-user-btn",
                        n_clicks=0,
                        style={
                            **button_style,
                            "backgroundColor": "#f44336",
                            "color": "white",
                            ":hover": {"backgroundColor": "#e53935"},
                        },
                    ),      
        html.Button(
                        "Clear Users(Only leave 2)",
                        id="clear-users-btn",
                        n_clicks=0,
                        style={
                            **button_style,
                            "backgroundColor": "#e53935",
                            "color": "white",
                            ":hover": {"backgroundColor": "#e53935"},
                        },
                    ),            



        html.Div([
            # User 1 Panel (Sender)
            html.Div([
                html.H4("User 1 (Sender)"),
                dcc.Input(id="user1-message", type="text", placeholder="Type a message...", style={"width": "100%"}),
                html.Button("Send", id="send-btn", style={**button_style, "backgroundColor": "darkgrey","color":"white", "marginTop": "10px"}),
                html.Div(id="user1-chat-box", children=[], style={"border": "1px solid #ccc", "padding": "10px", "height": "300px", "overflowY": "scroll"}),
            ], style={"width": "45%", "display": "inline-block", "verticalAlign": "top", "padding": "20px"}),

            # User 2 Panel (Receiver)
            html.Div([
                html.H4("User 2 (Receiver)"),
                html.Div(id="user2-chat-box", children=[], style={"border": "1px solid #ccc", "padding": "10px", "height": "300px", "overflowY": "scroll"})
            ], style={"width": "45%", "display": "inline-block", "verticalAlign": "top", "padding": "20px"}),
        ]),

        html.Div([
        html.H4("Rekey Results"),
        html.Div(id="rekey-time-output", style={"margin-top": "10px"})
        ]),

        html.Div([
        html.H4("Encryption Test Results"),
        html.Div(id="enc-time-output", style={"margin-top": "10px"}),
        html.Div(id="dec-time-output", style={"margin-top": "10px"}),
        html.Div(id="overhead-output", style={"margin-top": "10px"}),
    ])
    ], style={"padding": "40px"})
