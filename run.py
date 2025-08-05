#!/usr/bin/env python3
from app import app, db

if __name__ == '__main__':
    with app.app_context():
        # Create database tables
        db.create_all()
        print("Database tables created successfully!")
    
    print("Starting Password Manager Backend...")
    print("Backend will be available at: http://localhost:5000")
    print("API endpoints:")
    print("  POST /api/register - Register new user")
    print("  POST /api/login - Login user")
    print("  POST /api/logout - Logout user")
    print("  GET /api/check-auth - Check authentication status")
    print("  GET /api/passwords - Get all password entries")
    print("  POST /api/passwords - Create new password entry")
    print("  PUT /api/passwords/<id> - Update password entry")
    print("  DELETE /api/passwords/<id> - Delete password entry")
    print("\nPress Ctrl+C to stop the server")
    
    app.run(host='0.0.0.0', port=5000, debug=True)

