import json
import os

USER_FILE = "users.json"

def load_group_users():
    if os.path.exists(USER_FILE):
        with open(USER_FILE, "r") as f:
            return json.load(f)
    else:
        return {}

def save_group_users(users_dict):
    with open(USER_FILE, "w") as f:
        json.dump(users_dict, f, indent=2)
