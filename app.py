import os
import re
import uuid
from io import BytesIO
from flask import Flask, render_template, request, redirect, url_for, flash, send_file
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from flask_bcrypt import Bcrypt
from werkzeug.utils import secure_filename
from werkzeug.exceptions import RequestEntityTooLarge
from dotenv import load_dotenv
import cloudinary
import cloudinary.uploader
import cloudinary.utils
from Crypto.Cipher import AES
import requests
from flask import current_app  

# Load .env variables
load_dotenv()

# Constants
MAX_FILE_SIZE_MB = 50
DB_NAME = "users.db"
ALLOWED_RESOURCE_TYPE = "raw"

# Flask app config
app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "defaultsecret")
app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{DB_NAME}"
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_SIZE_MB * 1024 * 1024

# Extensions
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"

# Cloudinary config
cloudinary.config(
    cloud_name=os.getenv("CLOUDINARY_CLOUD_NAME"),
    api_key=os.getenv("CLOUDINARY_API_KEY"),
    api_secret=os.getenv("CLOUDINARY_API_SECRET")
)

# Encryption helpers
def adjust_key(key, size=16):
    return key[:size].ljust(size, '0')

def encrypt_data(data, key):
    key = adjust_key(key)
    cipher = AES.new(key.encode(), AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return cipher.nonce + tag + ciphertext

def decrypt_data(data, key):
    key = adjust_key(key)
    nonce, tag, ciphertext = data[:16], data[16:32], data[32:]
    cipher = AES.new(key.encode(), AES.MODE_EAX, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)

def safe_filename(name):
    return re.sub(r'[^A-Za-z0-9_.-]', '_', name)

# Models
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    password = db.Column(db.String(150), nullable=False)

class File(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    original_name = db.Column(db.String(255), nullable=False)
    public_id = db.Column(db.String(255), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

# DB initialization
@app.before_request
def create_tables_once():
    if not os.path.exists(DB_NAME):
        db.create_all()

# Login manager
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# Register
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        if not username or not password:
            flash("Username and password are required.", "warning")
            return redirect(url_for("register"))

        if User.query.filter_by(username=username).first():
            flash("Username already exists.", "danger")
            return redirect(url_for("register"))

        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')
        db.session.add(User(username=username, password=hashed_password))
        db.session.commit()
        flash("Registration successful. Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")

# Login
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        if user and bcrypt.check_password_hash(user.password, password):
            login_user(user)
            return redirect(url_for("dashboard"))
        flash("Invalid credentials.", "danger")
    return render_template("login.html")

# Logout
@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash("Logged out.", "info")
    return redirect(url_for("login"))

# Dashboard
@app.route('/')
@login_required
def dashboard():
    files = File.query.filter_by(user_id=current_user.id).all()
    return render_template("dashboard.html", username=current_user.username, files=files)

# Upload
@app.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    if request.method == "POST":
        uploaded_file = request.files["file"]
        if uploaded_file.filename == "":
            flash("No file selected.", "danger")
            return redirect(url_for("upload"))

        try:
            file_data = uploaded_file.read()
            encryption_key = os.getenv("ENCRYPTION_KEY")
            encrypted = encrypt_data(file_data, encryption_key)

            public_id = f"user_{current_user.id}_{uuid.uuid4().hex}"

            upload_result = cloudinary.uploader.upload_large(
                BytesIO(encrypted),
                resource_type="raw",  # Critical for binary files like PDF, ZIP
                public_id=public_id,
                folder="user_files",
                use_filename=True,
                unique_filename=False,
                overwrite=True
            )

            new_file = File(
                user_id=current_user.id,
                original_name=uploaded_file.filename,
                public_id=upload_result["public_id"]
            )
            db.session.add(new_file)
            db.session.commit()

            flash("File uploaded successfully.", "success")
            return redirect(url_for("dashboard"))
        except Exception as e:
            flash(f"Upload failed: {str(e)}", "danger")
            return redirect(url_for("upload"))

    return render_template("upload.html")
@app.route("/download/<int:file_id>")
@login_required
def download(file_id):
    file = File.query.filter_by(id=file_id, user_id=current_user.id).first()
    if not file:
        flash("File not found.", "danger")
        return redirect(url_for("dashboard"))

    try:
        file_url, _ = cloudinary.utils.cloudinary_url(
            file.public_id,
            resource_type="raw",  # Must match the upload type
            secure=True
        )

        response = requests.get(file_url)
        if response.status_code != 200:
            flash(f"Failed to retrieve file. HTTP status: {response.status_code}", "danger")
            return redirect(url_for("dashboard"))

        encryption_key = os.getenv("ENCRYPTION_KEY")
        decrypted = decrypt_data(response.content, encryption_key)

        return send_file(
            BytesIO(decrypted),
            as_attachment=True,
            download_name=file.original_name,
            mimetype="application/octet-stream"
        )
    except Exception as e:
        flash(f"Download failed: {str(e)}", "danger")
        return redirect(url_for("dashboard"))
# Delete
@app.route('/delete/<int:file_id>', methods=['POST'])
@login_required
def delete(file_id):
    file = File.query.filter_by(id=file_id, user_id=current_user.id).first()
    if not file:
        flash("File not found.", "danger")
        return redirect(url_for("dashboard"))

    try:
        cloudinary.uploader.destroy(file.public_id, resource_type="raw")
        db.session.delete(file)
        db.session.commit()
        flash("File deleted.", "success")
    except Exception as e:
        flash(f"Delete failed: {e}", "danger")

    return redirect(url_for("dashboard"))

# Handle large files
@app.errorhandler(RequestEntityTooLarge)
def file_too_large(e):
    flash(f"File exceeds {MAX_FILE_SIZE_MB}MB limit.", "danger")
    return redirect(url_for("dashboard"))

# Run
if __name__ == "__main__":
    app.run(debug=True)