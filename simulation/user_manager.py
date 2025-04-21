import json
import hashlib
from datetime import datetime

USER_FILE = "data/users.json"

class UserManager:
    def __init__(self):
        self.users = self.load_users()

    def load_users(self):
        try:
            with open(USER_FILE, "r") as f:
                return json.load(f)
        except FileNotFoundError:
            return {}

    def save_users(self):
        with open(USER_FILE, "w") as f:
            json.dump(self.users, f, indent=4)

    def hash_password(self, password):
        return hashlib.sha256(password.encode()).hexdigest()

    def register_user(self, username, password):
        if username in self.users:
            return False, "Username already exists."
        self.users[username] = {
            "password": self.hash_password(password),
            "last_login": None
        }
        self.save_users()
        return True, "User registered successfully."

    def login_user(self, username, password):
        user = self.users.get(username)
        if not user or user["password"] != self.hash_password(password):
            return False, "Invalid username or password."
        self.users[username]["last_login"] = datetime.now().isoformat()
        self.save_users()
        return True, "Login successful."
