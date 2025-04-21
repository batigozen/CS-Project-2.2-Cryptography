class User:
    def __init__(self, username, password):
        self.username = username
        self.password = password  # For simplicity, not hashed here
        self.logged_in = False

    def login(self, input_username, input_password):
        if self.username == input_username and self.password == input_password:
            self.logged_in = True
            return True
        return False
