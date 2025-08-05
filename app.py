from flask import Flask, request, jsonify, session
from flask_cors import CORS
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64
import os
from datetime import datetime

app = Flask(__name__)
app.config['SECRET_KEY'] = os.urandom(24)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///password_manager.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Enable CORS for all routes
CORS(app, supports_credentials=True)

db = SQLAlchemy(app)

# Database Models
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(120), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Relationship with password entries
    password_entries = db.relationship('PasswordEntry', backref='user', lazy=True, cascade='all, delete-orphan')

class PasswordEntry(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(100), nullable=False)
    website = db.Column(db.String(200))
    username = db.Column(db.String(100))
    encrypted_password = db.Column(db.Text, nullable=False)
    notes = db.Column(db.Text)
    category = db.Column(db.String(50))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Foreign key to User
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

# Encryption utilities
class PasswordEncryption:
    @staticmethod
    def generate_key_from_password(password: str, salt: bytes = None) -> bytes:
        """Generate encryption key from master password"""
        if salt is None:
            salt = b'password_manager_salt'  # In production, use random salt per user
        
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
        return key
    
    @staticmethod
    def encrypt_password(password: str, master_password: str) -> str:
        """Encrypt password using master password"""
        key = PasswordEncryption.generate_key_from_password(master_password)
        f = Fernet(key)
        encrypted_password = f.encrypt(password.encode())
        return base64.urlsafe_b64encode(encrypted_password).decode()
    
    @staticmethod
    def decrypt_password(encrypted_password: str, master_password: str) -> str:
        """Decrypt password using master password"""
        try:
            key = PasswordEncryption.generate_key_from_password(master_password)
            f = Fernet(key)
            encrypted_data = base64.urlsafe_b64decode(encrypted_password.encode())
            decrypted_password = f.decrypt(encrypted_data)
            return decrypted_password.decode()
        except Exception as e:
            raise ValueError("Invalid master password or corrupted data")

# Authentication routes
@app.route('/api/register', methods=['POST'])
def register():
    try:
        data = request.get_json()
        username = data.get('username')
        password = data.get('password')
        
        if not username or not password:
            return jsonify({'error': 'Username and password are required'}), 400
        
        # Check if user already exists
        if User.query.filter_by(username=username).first():
            return jsonify({'error': 'Username already exists'}), 400
        
        # Create new user
        password_hash = generate_password_hash(password)
        new_user = User(username=username, password_hash=password_hash)
        
        db.session.add(new_user)
        db.session.commit()
        
        return jsonify({'message': 'User registered successfully'}), 201
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/login', methods=['POST'])
def login():
    try:
        data = request.get_json()
        username = data.get('username')
        password = data.get('password')
        
        if not username or not password:
            return jsonify({'error': 'Username and password are required'}), 400
        
        user = User.query.filter_by(username=username).first()
        
        if user and check_password_hash(user.password_hash, password):
            session['user_id'] = user.id
            session['username'] = user.username
            session['master_password'] = password  # Store for encryption/decryption
            
            return jsonify({
                'message': 'Login successful',
                'user': {
                    'id': user.id,
                    'username': user.username
                }
            }), 200
        else:
            return jsonify({'error': 'Invalid username or password'}), 401
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({'message': 'Logout successful'}), 200

@app.route('/api/check-auth', methods=['GET'])
def check_auth():
    if 'user_id' in session:
        return jsonify({
            'authenticated': True,
            'user': {
                'id': session['user_id'],
                'username': session['username']
            }
        }), 200
    else:
        return jsonify({'authenticated': False}), 401

# Password entry routes
@app.route('/api/passwords', methods=['GET'])
def get_passwords():
    if 'user_id' not in session:
        return jsonify({'error': 'Not authenticated'}), 401
    
    try:
        user_id = session['user_id']
        master_password = session['master_password']
        
        entries = PasswordEntry.query.filter_by(user_id=user_id).all()
        
        result = []
        for entry in entries:
            try:
                decrypted_password = PasswordEncryption.decrypt_password(
                    entry.encrypted_password, master_password
                )
                result.append({
                    'id': entry.id,
                    'title': entry.title,
                    'website': entry.website,
                    'username': entry.username,
                    'password': decrypted_password,
                    'notes': entry.notes,
                    'category': entry.category,
                    'created_at': entry.created_at.isoformat(),
                    'updated_at': entry.updated_at.isoformat()
                })
            except ValueError:
                # Skip entries that can't be decrypted
                continue
        
        return jsonify(result), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/passwords', methods=['POST'])
def create_password():
    if 'user_id' not in session:
        return jsonify({'error': 'Not authenticated'}), 401
    
    try:
        data = request.get_json()
        user_id = session['user_id']
        master_password = session['master_password']
        
        # Validate required fields
        if not data.get('title') or not data.get('password'):
            return jsonify({'error': 'Title and password are required'}), 400
        
        # Encrypt the password
        encrypted_password = PasswordEncryption.encrypt_password(
            data['password'], master_password
        )
        
        # Create new password entry
        new_entry = PasswordEntry(
            title=data['title'],
            website=data.get('website', ''),
            username=data.get('username', ''),
            encrypted_password=encrypted_password,
            notes=data.get('notes', ''),
            category=data.get('category', ''),
            user_id=user_id
        )
        
        db.session.add(new_entry)
        db.session.commit()
        
        return jsonify({
            'message': 'Password entry created successfully',
            'id': new_entry.id
        }), 201
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/passwords/<int:entry_id>', methods=['PUT'])
def update_password(entry_id):
    if 'user_id' not in session:
        return jsonify({'error': 'Not authenticated'}), 401
    
    try:
        data = request.get_json()
        user_id = session['user_id']
        master_password = session['master_password']
        
        # Find the entry
        entry = PasswordEntry.query.filter_by(id=entry_id, user_id=user_id).first()
        if not entry:
            return jsonify({'error': 'Password entry not found'}), 404
        
        # Update fields
        if 'title' in data:
            entry.title = data['title']
        if 'website' in data:
            entry.website = data['website']
        if 'username' in data:
            entry.username = data['username']
        if 'password' in data:
            entry.encrypted_password = PasswordEncryption.encrypt_password(
                data['password'], master_password
            )
        if 'notes' in data:
            entry.notes = data['notes']
        if 'category' in data:
            entry.category = data['category']
        
        entry.updated_at = datetime.utcnow()
        
        db.session.commit()
        
        return jsonify({'message': 'Password entry updated successfully'}), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/passwords/<int:entry_id>', methods=['DELETE'])
def delete_password(entry_id):
    if 'user_id' not in session:
        return jsonify({'error': 'Not authenticated'}), 401
    
    try:
        user_id = session['user_id']
        
        # Find the entry
        entry = PasswordEntry.query.filter_by(id=entry_id, user_id=user_id).first()
        if not entry:
            return jsonify({'error': 'Password entry not found'}), 404
        
        db.session.delete(entry)
        db.session.commit()
        
        return jsonify({'message': 'Password entry deleted successfully'}), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Initialize database
def create_tables():
    db.create_all()

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(host='0.0.0.0', port=5000, debug=True)

