# Password Manager Backend

Backend API untuk aplikasi Password Manager menggunakan Flask dengan enkripsi password.

## Fitur

- **Autentikasi User**: Registrasi, login, logout dengan session management
- **Enkripsi Password**: Semua password dienkripsi menggunakan master password user
- **CRUD Operations**: Create, Read, Update, Delete untuk catatan password
- **Database SQLite**: Penyimpanan data lokal yang aman
- **CORS Support**: Mendukung komunikasi dengan frontend React

## Struktur Database

### User Table
- `id`: Primary key
- `username`: Username unik
- `password_hash`: Hash dari master password
- `created_at`: Timestamp pembuatan akun

### PasswordEntry Table
- `id`: Primary key
- `title`: Judul/nama untuk catatan password
- `website`: URL website (opsional)
- `username`: Username untuk website/service
- `encrypted_password`: Password yang dienkripsi
- `notes`: Catatan tambahan (opsional)
- `category`: Kategori (opsional)
- `created_at`: Timestamp pembuatan
- `updated_at`: Timestamp update terakhir
- `user_id`: Foreign key ke User table

## API Endpoints

### Authentication
- `POST /api/register` - Registrasi user baru
- `POST /api/login` - Login user
- `POST /api/logout` - Logout user
- `GET /api/check-auth` - Cek status autentikasi

### Password Management
- `GET /api/passwords` - Ambil semua catatan password user
- `POST /api/passwords` - Buat catatan password baru
- `PUT /api/passwords/<id>` - Update catatan password
- `DELETE /api/passwords/<id>` - Hapus catatan password

## Instalasi dan Menjalankan

1. Buat virtual environment:
```bash
python3 -m venv venv
source venv/bin/activate  # Linux/Mac
# atau
venv\Scripts\activate  # Windows
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

3. Jalankan aplikasi:
```bash
python run.py
```

Backend akan berjalan di `http://localhost:5000`

## Keamanan

- Password master user di-hash menggunakan Werkzeug
- Semua password entry dienkripsi menggunakan Fernet (AES 128)
- Key enkripsi digenerate dari master password menggunakan PBKDF2
- Session-based authentication
- CORS dikonfigurasi untuk komunikasi dengan frontend

## Environment Variables

Aplikasi menggunakan konfigurasi default, namun bisa dikustomisasi:
- `SECRET_KEY`: Otomatis digenerate untuk session security
- `SQLALCHEMY_DATABASE_URI`: Default menggunakan SQLite lokal

## Database

Database SQLite akan dibuat otomatis di `password_manager.db` saat pertama kali menjalankan aplikasi.

