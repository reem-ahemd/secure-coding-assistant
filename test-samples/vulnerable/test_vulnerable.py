
import sqlite3
import subprocess
import pickle
import hashlib
import random
import os
import requests

# SQL Injection
def get_user(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = " + user_id)

# Command Injection
def run_command(user_input):
    subprocess.run(user_input, shell=True)

# Hardcoded Credentials
password = "admin12345"
api_key = "my-secret-api-key"

# Path Traversal
def read_file(base_path, user_input):
    return open(base_path + user_input).read()

# Insecure Deserialization
def load_data(data):
    return pickle.loads(data)

# Weak Cryptography
def hash_data(data):
    return hashlib.md5(data.encode()).hexdigest()

# Insecure Randomness
def create_token():
    return random.random()

# Code Injection
def calculate(user_input):
    return eval(user_input)

# Possible SSRF
def fetch_url(request):
    return requests.get(request.args.get("url"))
