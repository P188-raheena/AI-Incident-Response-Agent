import sqlite3
import bcrypt

DB_NAME = "incident_history.db"


# CREATE USERS TABLE

def create_users_table():

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()
    conn.close()


# REGISTER NEW USER

def register_user(username, password):

    if len(password.encode("utf-8")) > 72:
        return False, "Password must not exceed 72 bytes."

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    try:

        hashed_password = bcrypt.hashpw(
            password.encode("utf-8"),
            bcrypt.gensalt()
        )

        cursor.execute("""
            INSERT INTO users (username, password)
            VALUES (?, ?)
        """, (
            username,
            hashed_password.decode("utf-8")
        ))

        conn.commit()

        return True, "Registration successful!"

    except sqlite3.IntegrityError:

        return False, "Username already exists."

    finally:
        conn.close()


# LOGIN USER

def login_user(username, password):

    if len(password.encode("utf-8")) > 72:
        return False

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT password FROM users
        WHERE username = ?
    """, (username,))

    result = cursor.fetchone()

    conn.close()

    if result:

        stored_password = result[0].encode("utf-8")

        if bcrypt.checkpw(
            password.encode("utf-8"),
            stored_password
        ):
            return True

    return False


# GET USER INFORMATION

def get_user_info(username):

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT username, created_at
        FROM users
        WHERE username = ?
    """, (username,))

    result = cursor.fetchone()

    conn.close()

    return result


# CHANGE PASSWORD

def change_password(username, current_password, new_password):

    if len(current_password.encode("utf-8")) > 72:
        return False, "Invalid current password."

    if len(new_password.encode("utf-8")) > 72:
        return False, "New password must not exceed 72 bytes."

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT password FROM users
        WHERE username = ?
    """, (username,))

    result = cursor.fetchone()

    if not result:
        conn.close()
        return False, "User account not found."

    stored_password = result[0].encode("utf-8")

    # Verify current password

    if not bcrypt.checkpw(
        current_password.encode("utf-8"),
        stored_password
    ):

        conn.close()
        return False, "Current password is incorrect."

    # Hash new password

    hashed_password = bcrypt.hashpw(
        new_password.encode("utf-8"),
        bcrypt.gensalt()
    )

    # Update password

    cursor.execute("""
        UPDATE users
        SET password = ?
        WHERE username = ?
    """, (
        hashed_password.decode("utf-8"),
        username
    ))

    conn.commit()
    conn.close()

    return True, "Password changed successfully!"