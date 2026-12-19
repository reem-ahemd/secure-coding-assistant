
import sqlite3
import subprocess
import pickle
import hashlib
import random
import requests

# 1. SQL Injection
def get_user(user_id):
    cursor = sqlite3.connect("test.db").cursor()
    cursor.execute("SELECT * FROM users WHERE id = " + user_id)

# 2. OS Command Injection
def run_command(user_input):
    subprocess.run(user_input, shell=True)

# 3. Hardcoded Credentials
password = "admin12345"
api_key = "my-secret-api-key"

# 4. Path Traversal
def read_file(base_path, user_input):
    return open(base_path + user_input).read()

# 5. Insecure Deserialization
def load_data(data):
    return pickle.loads(data)

# 6. Weak Cryptography
def hash_data(data):
    return hashlib.md5(data.encode()).hexdigest()

# 7. Insecure Randomness
def generate_token():
    return random.random()

# 8. Code Injection
def calculate(expression):
    return eval(expression)

# 9. Server-Side Request Forgery
def fetch_url():
    return requests.get(request.args.get("url"))
