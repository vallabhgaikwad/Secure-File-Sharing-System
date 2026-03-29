from flask import Flask, render_template, request, redirect, send_file
import sqlite3
import os
import re

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# ---------------- FOLDER SETUP ----------------
UPLOAD_FOLDER = os.path.join(os.getcwd(), 'uploads')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# ---------------- ENCRYPTION ----------------
key = get_random_bytes(16)

def encrypt_file(data):
    cipher = AES.new(key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return cipher.nonce + tag + ciphertext

def decrypt_file(enc_data):
    nonce = enc_data[:16]
    tag = enc_data[16:32]
    ciphertext = enc_data[32:]
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)

# ---------------- PASSWORD VALIDATION ----------------
def is_strong_password(password):
    return (
        len(password) >= 8 and
        re.search(r"[A-Z]", password) and
        re.search(r"[0-9]", password) and
        re.search(r"[!@#$%^&*(),.?\":{}|<>]", password)
    )

# ---------------- DATABASE ----------------
def init_db():
    conn = sqlite3.connect('database.db')
    c = conn.cursor()

    c.execute('CREATE TABLE IF NOT EXISTS users (username TEXT, password TEXT)')
    
    c.execute('''
    CREATE TABLE IF NOT EXISTS logs (
        username TEXT,
        filename TEXT,
        action TEXT,
        time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    ''')

    conn.commit()
    conn.close()

init_db()

# ---------------- ROUTES ----------------

@app.route('/')
def home():
    return render_template('login.html')

@app.route('/register', methods=['GET','POST'])
def register():
    if request.method == 'POST':
        user = request.form['username']
        pwd = request.form['password']

        if not is_strong_password(pwd):
            return "⚠️ Weak password! Must include uppercase, number, special char and 8+ length."

        hashed_pwd = generate_password_hash(pwd)

        conn = sqlite3.connect('database.db')
        c = conn.cursor()
        c.execute("INSERT INTO users VALUES (?,?)",(user,hashed_pwd))
        conn.commit()
        conn.close()

        return redirect('/')
    return render_template('register.html')

@app.route('/login', methods=['POST'])
def login():
    user = request.form['username']
    pwd = request.form['password']

    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("SELECT * FROM users WHERE username=?", (user,))
    result = c.fetchone()
    conn.close()

    if result and check_password_hash(result[1], pwd):
        files = os.listdir(UPLOAD_FOLDER)
        return render_template('dashboard.html', user=user, files=files)
    else:
        return "❌ Invalid Login"

@app.route('/upload', methods=['POST'])
def upload():
    file = request.files['file']
    data = file.read()

    encrypted = encrypt_file(data)

    filename = file.filename
    path = os.path.join(UPLOAD_FOLDER, filename)

    with open(path, 'wb') as f:
        f.write(encrypted)

    # Log upload
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("INSERT INTO logs VALUES (?,?,?,CURRENT_TIMESTAMP)", ("User", filename, "UPLOAD"))
    conn.commit()
    conn.close()

    files = os.listdir(UPLOAD_FOLDER)
    return render_template('dashboard.html', user="User", files=files)

@app.route('/download/<filename>')
def download(filename):
    path = os.path.join(UPLOAD_FOLDER, filename)

    with open(path, 'rb') as f:
        enc_data = f.read()

    decrypted = decrypt_file(enc_data)

    temp_path = "temp_" + filename
    with open(temp_path, 'wb') as f:
        f.write(decrypted)

    # Log download
    conn = sqlite3.connect('database.db')
    c = conn.cursor()
    c.execute("INSERT INTO logs VALUES (?,?,?,CURRENT_TIMESTAMP)", ("User", filename, "DOWNLOAD"))
    conn.commit()
    conn.close()

    # Self-destruct 🔥
    os.remove(path)

    return send_file(temp_path, as_attachment=True)

@app.route('/attack-test')
def attack():
    return "⚠️ Unauthorized access attempt detected and blocked!"

# ---------------- RUN ----------------
if __name__ == '__main__':
    app.run(debug=True)