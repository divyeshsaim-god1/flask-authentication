"""
Flask authentication API — reviewed and reorganized version.

Assumptions based on the supplied app.py:
- db.py exports SessionLocal.
- models.py exports User, Role, RefreshToken, RevokedAccessToken, Student.
- User has: id, name, email, password_hash, is_active, role.
- Role has: name, permissions.
- RefreshToken has: user_id, jti, family_id, expires_at, is_revoked.
- RevokedAccessToken has: jti, expires_at.
- Student has: id, name, user_id.

This file does not replace db.py, models.py, migrations, or .env.
"""

import hashlib
import hmac
import logging
import os
import uuid
from datetime import datetime, timedelta, timezone
from functools import wraps

import jwt
from dotenv import load_dotenv
from flask import Flask, g, make_response, request
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from redis.exceptions import RedisError
from werkzeug.security import check_password_hash, generate_password_hash

from db import SessionLocal
from models import User, Role, RefreshToken, RevokedAccessToken, Student


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

load_dotenv()

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024  # 1 MB JSON request limit

JWT_SECRET_KEY = os.environ.get("JWT_SECRET_KEY")
CSRF_SECRET_KEY = os.environ.get("CSRF_SECRET_KEY")
REDIS_URL = os.environ.get("REDIS_URL")

if not JWT_SECRET_KEY:
    raise RuntimeError("JWT_SECRET_KEY environment variable is not set")
if not CSRF_SECRET_KEY:
    raise RuntimeError("CSRF_SECRET_KEY environment variable is not set")
if not REDIS_URL:
    raise RuntimeError("REDIS_URL environment variable is not set")

# Keep the temporary 2-minute access lifetime from the supplied project.
ACCESS_TOKEN_MINUTES = int(os.environ.get("ACCESS_TOKEN_MINUTES", "2"))
REFRESH_TOKEN_DAYS = int(os.environ.get("REFRESH_TOKEN_DAYS", "7"))

JWT_ALGORITHM = "HS256"
JWT_ISSUER = "college-auth-server"
JWT_AUDIENCE = "college-api"

FLASK_DEBUG = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
COOKIE_SAMESITE = "Lax"
COOKIE_PATH = "/"

if not FLASK_DEBUG and not COOKIE_SECURE:
    app.logger.warning(
        "COOKIE_SECURE is false. Enable it when deploying behind HTTPS."
    )

CORS(
    app,
    resources={
        r"/api/*": {
            "origins": ["http://localhost:5173"],
            "methods": ["GET", "POST", "PUT", "PATCH", "DELETE"],
            "allow_headers": ["Content-Type", "Authorization", "X-CSRF-Token"],
        }
    },
    supports_credentials=True,
)

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["100 per minute"],
    headers_enabled=True,
    storage_uri=REDIS_URL,
    swallow_errors=False,
    in_memory_fallback_enabled=False,
)


# ---------------------------------------------------------------------------
# General helpers
# ---------------------------------------------------------------------------

def utc_now():
    return datetime.now(timezone.utc)


def error_response(message, status):
    return {"error": message}, status


def set_auth_cookies(response, access_token, refresh_token, csrf_token):
    response.set_cookie(
        "access_token",
        access_token,
        max_age=ACCESS_TOKEN_MINUTES * 60,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite=COOKIE_SAMESITE,
        path=COOKIE_PATH,
    )
    response.set_cookie(
        "refresh_token",
        refresh_token,
        max_age=REFRESH_TOKEN_DAYS * 24 * 60 * 60,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite=COOKIE_SAMESITE,
        path=COOKIE_PATH,
    )
    response.set_cookie(
        "csrf_token",
        csrf_token,
        max_age=REFRESH_TOKEN_DAYS * 24 * 60 * 60,
        httponly=False,  # JS must read this and copy it into X-CSRF-Token.
        secure=COOKIE_SECURE,
        samesite=COOKIE_SAMESITE,
        path=COOKIE_PATH,
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return response


def clear_auth_cookies(response):
    for cookie_name in ("access_token", "refresh_token", "csrf_token"):
        response.delete_cookie(
            cookie_name,
            path=COOKIE_PATH,
            secure=COOKIE_SECURE,
            httponly=(cookie_name != "csrf_token"),
            samesite=COOKIE_SAMESITE,
        )
    response.headers["Cache-Control"] = "no-store"
    return response


def create_jwt(user, token_type, jti, family_id, expires_at):
    payload = {
        "user_id": user.id,
        "jti": jti,
        "family_id": family_id,
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "token_type": token_type,
        "iat": utc_now(),
        "exp": expires_at,
    }
    return jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


def decode_jwt(token, expected_type, required_claims=None):
    claims = [
        "exp", "iat", "jti", "user_id", "token_type",
        "family_id", "iss", "aud",
    ]
    if required_claims:
        claims.extend(required_claims)

    decoded = jwt.decode(
        token,
        JWT_SECRET_KEY,
        algorithms=[JWT_ALGORITHM],
        issuer=JWT_ISSUER,
        audience=JWT_AUDIENCE,
        options={"require": list(set(claims))},
    )
    if decoded.get("token_type") != expected_type:
        raise jwt.InvalidTokenError("Unexpected token type")
    return decoded


# ---------------------------------------------------------------------------
# CSRF token generation and verification
# ---------------------------------------------------------------------------

def generate_csrf_token(family_id):
    random_value = os.urandom(32).hex()
    message = f"{family_id}.{random_value}".encode()
    signature = hmac.new(
        CSRF_SECRET_KEY.encode(),
        message,
        hashlib.sha256,
    ).hexdigest()
    return f"{random_value}.{signature}"


def verify_csrf_token(token, family_id):
    if not token or not family_id:
        return False

    try:
        random_value, supplied_signature = token.split(".", 1)
    except ValueError:
        return False

    message = f"{family_id}.{random_value}".encode()
    expected_signature = hmac.new(
        CSRF_SECRET_KEY.encode(),
        message,
        hashlib.sha256,
    ).hexdigest()

    return hmac.compare_digest(supplied_signature, expected_signature)


def generate_pre_auth_csrf_token():
    return generate_csrf_token("pre-auth")


def validate_csrf_request(pre_auth=False):
    csrf_cookie = request.cookies.get("csrf_token")
    csrf_header = request.headers.get("X-CSRF-Token")

    if not csrf_cookie or not csrf_header:
        return False

    if not hmac.compare_digest(csrf_cookie, csrf_header):
        return False

    if pre_auth:
        return verify_csrf_token(csrf_cookie, "pre-auth")

    # For authenticated state-changing requests, bind the CSRF token to the
    # refresh-token family. Do not require a still-live access token here:
    # refresh/logout must remain usable when the short-lived access token expires.
    refresh_token = request.cookies.get("refresh_token")
    if not refresh_token:
        return False

    try:
        claims = decode_jwt("".join(refresh_token), "refresh")
    except jwt.InvalidTokenError:
        return False

    family_id = claims.get("family_id")
    user_id = claims.get("user_id")
    jti = claims.get("jti")
    if not family_id or not user_id or not jti:
        return False

    # Do not check the refresh-token database revocation state here.
    # /api/refresh must be allowed to receive a previously rotated token so
    # that its reuse-detection logic can revoke the entire token family.
    # Protected business routes perform their own active-family check in
    # token_required; logout also handles already-revoked sessions safely.
    return verify_csrf_token(csrf_cookie, family_id)


@app.before_request
def protect_csrf():
    if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return None

    if request.path in {"/api/login", "/api/register"}:
        valid = validate_csrf_request(pre_auth=True)
    else:
        valid = validate_csrf_request(pre_auth=False)

    if not valid:
        return error_response("CSRF token missing or invalid", 403)
    return None


# ---------------------------------------------------------------------------
# Security headers and error handlers
# ---------------------------------------------------------------------------

@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )
    if COOKIE_SECURE:
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains"
        )
    response.headers["Cache-Control"] = response.headers.get(
        "Cache-Control", "no-store"
    )
    return response


@app.errorhandler(RedisError)
def handle_redis_error(error):
    app.logger.error("Redis storage failure (%s)", type(error).__name__)
    return error_response("Service temporarily unavailable", 503)


@app.errorhandler(429)
def handle_rate_limit(error):
    response = make_response({
        "error": "Too many requests",
        "message": "Please try again later.",
    }, 429)
    # Preserve Retry-After and other rate-limit headers from Flask-Limiter.
    original = error.get_response()
    if original.headers.get("Retry-After"):
        response.headers["Retry-After"] = original.headers["Retry-After"]
    return response


# ---------------------------------------------------------------------------
# Authentication and authorization decorators
# ---------------------------------------------------------------------------

def token_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        token = request.cookies.get("access_token")
        if not token:
            return error_response("Access token is missing", 401)

        try:
            claims = decode_jwt(token, "access")
        except jwt.ExpiredSignatureError:
            return error_response("Access token expired", 401)
        except jwt.InvalidTokenError:
            return error_response("Invalid access token", 401)

        session = SessionLocal()
        try:
            revoked = session.query(RevokedAccessToken).filter_by(
                jti=claims["jti"]
            ).first()
            user = session.get(User, claims["user_id"])
            active_family_token = session.query(RefreshToken.id).filter(
                RefreshToken.user_id == claims["user_id"],
                RefreshToken.family_id == claims["family_id"],
                RefreshToken.is_revoked.is_(False),
                RefreshToken.expires_at > utc_now(),
            ).first()

            if revoked:
                return error_response("Access token has been revoked", 401)
            if not user or not user.is_active:
                return error_response("User not found or inactive", 401)
            if not active_family_token:
                return error_response("Session has been revoked or expired", 401)

            # Store only the identity claims needed by downstream handlers.
            g.current_user = {
                "user_id": user.id,
                "family_id": claims["family_id"],
            }
        finally:
            session.close()

        return func(*args, **kwargs)

    return wrapper


def permission_required(required_permission):
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            session = SessionLocal()
            try:
                user = session.get(User, g.current_user["user_id"])
                if not user or not user.is_active:
                    return error_response("User not found or inactive", 401)

                permissions = {
                    permission.name for permission in user.role.permissions
                }
                if required_permission not in permissions:
                    return error_response("Permission denied", 403)
            finally:
                session.close()

            return func(*args, **kwargs)
        return wrapper
    return decorator


# ---------------------------------------------------------------------------
# Rate-limit identity helper
# ---------------------------------------------------------------------------

def get_account_identifier():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return request.remote_addr or "unknown"

    email = data.get("email", "")

    if not isinstance(email, str) or not email.strip():
        return request.remote_addr or "unknown"

    return email.strip().casefold()


# ---------------------------------------------------------------------------
# Basic route
# ---------------------------------------------------------------------------

@app.get("/")
def home():
    return {"message": "Authentication API is running"}, 200


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

@app.post("/api/register")
@limiter.limit("5 per minute")
@limiter.limit("3 per minute", key_func=get_account_identifier)
def register():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error_response("A valid JSON object is required", 400)

    name = data.get("name")
    email = data.get("email")
    password = data.get("password")

    if not all(isinstance(value, str) and value.strip()
               for value in (name, email, password)):
        return error_response("Name, email, and password are required", 400)

    name = name.strip()
    email = email.strip().casefold()

    if len(name) > 100 or len(email) > 150:
        return error_response("Name or email is too long", 400)
    if len(password) < 12:
        return error_response("Password must be at least 12 characters", 400)
    if len(password) > 1024:
        return error_response("Password is too long", 400)

    session = SessionLocal()
    try:
        role = session.query(Role).filter_by(name="student").first()
        if not role:
            return error_response("Default role is not configured", 500)

        existing = session.query(User).filter_by(email=email).first()
        if existing:
            return error_response("Email already registered", 409)

        user = User(
            name=name,
            email=email,
            password_hash=generate_password_hash(password),
            role=role,
        )
        session.add(user)
        session.commit()
        return {"message": "User registered successfully", "user_id": user.id}, 201
    except Exception:
        session.rollback()
        app.logger.exception("Registration failed")
        return error_response("Registration failed", 500)
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Login
# ---------------------------------------------------------------------------

@app.post("/api/login")
@limiter.limit("5 per minute", key_func=get_account_identifier)
def login():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error_response("A valid JSON object is required", 400)

    email = data.get("email")
    password = data.get("password")
    if not isinstance(email, str) or not isinstance(password, str):
        return error_response("Email and password are required", 400)

    session = SessionLocal()
    try:
        user = session.query(User).filter_by(
            email=email.strip().casefold()
        ).first()

        # Same response for unknown email and incorrect password.
        if not user or not check_password_hash(user.password_hash, password):
            return error_response("Invalid email or password", 401)
        if not user.is_active:
            return error_response("Account is inactive", 403)

        family_id = str(uuid.uuid4())
        access_jti = str(uuid.uuid4())
        refresh_jti = str(uuid.uuid4())

        access_expiry = utc_now() + timedelta(minutes=ACCESS_TOKEN_MINUTES)
        refresh_expiry = utc_now() + timedelta(days=REFRESH_TOKEN_DAYS)

        access_token = create_jwt(
            user, "access", access_jti, family_id, access_expiry
        )
        refresh_token = create_jwt(
            user, "refresh", refresh_jti, family_id, refresh_expiry
        )

        session.add(RefreshToken(
            user_id=user.id,
            jti=refresh_jti,
            family_id=family_id,
            expires_at=refresh_expiry,
        ))
        session.commit()

        csrf_token = generate_csrf_token(family_id)
        response = make_response({"message": "Login successful"}, 200)
        return set_auth_cookies(
            response, access_token, refresh_token, csrf_token
        )
    except Exception:
        session.rollback()
        app.logger.exception("Login failed")
        return error_response("Login failed", 500)
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Profile routes
# ---------------------------------------------------------------------------

@app.get("/api/self_profile")
@token_required
def self_profile():
    session = SessionLocal()
    try:
        user = session.get(User, g.current_user["user_id"])
        if not user or not user.is_active:
            return error_response("User not found or inactive", 401)
        return {
            "message": "Profile accessed successfully",
            "user_id": user.id,
            "name": user.name,
            "role": user.role.name,
        }, 200
    finally:
        session.close()


@app.get("/api/view_profile/<int:user_id>")
@token_required
def view_profile(user_id):
    session = SessionLocal()
    try:
        current_user = session.get(User, g.current_user["user_id"])
        if not current_user or not current_user.is_active:
            return error_response("User not found or inactive", 401)

        if current_user.role.name == "student":
            if current_user.id != user_id:
                return error_response("Access denied", 403)
        else:
            permissions = {
                permission.name for permission in current_user.role.permissions
            }
            if "view_students" not in permissions:
                return error_response("Permission denied", 403)

        target = session.get(User, user_id)
        if not target or not target.is_active or target.role.name != "student":
            return error_response("Student profile not found", 404)

        return {
            "message": "Profile accessed successfully",
            "user_id": target.id,
            "name": target.name,
            "role": target.role.name,
        }, 200
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Permission-based sample routes
# ---------------------------------------------------------------------------

@app.get("/api/students")
@token_required
@permission_required("view_students")
def get_students():
    return {"message": "Students retrieved successfully"}, 200


@app.patch("/api/students/update")
@token_required
@permission_required("update_students")
def update_student():
    return {"message": "Student updated successfully"}, 200


@app.delete("/api/students")
@token_required
@permission_required("delete_students")
def delete_student():
    return {"message": "Student deleted successfully"}, 200


@app.get("/api/courses")
@token_required
@permission_required("view_courses")
def get_courses():
    return {"message": "Courses retrieved successfully"}, 200


@app.get("/api/students/<int:student_id>")
@token_required
@permission_required("view_students")
def get_student(student_id):
    session = SessionLocal()
    try:
        student = session.get(Student, student_id)
        if not student:
            return error_response("Student not found", 404)
        return {"id": student.id, "name": student.name}, 200
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Refresh-token rotation
# ---------------------------------------------------------------------------

@app.post("/api/refresh")
@limiter.limit("10 per minute")
def refresh():
    raw_token = request.cookies.get("refresh_token")
    if not raw_token:
        return error_response("Refresh token missing", 401)

    try:
        claims = decode_jwt(raw_token, "refresh")
    except jwt.ExpiredSignatureError:
        return error_response("Refresh token expired", 401)
    except jwt.InvalidTokenError:
        return error_response("Invalid refresh token", 401)

    user_id = claims["user_id"]
    old_jti = claims["jti"]
    family_id = claims["family_id"]

    session = SessionLocal()
    try:
        old_record = session.query(RefreshToken).filter_by(
            jti=old_jti,
            user_id=user_id,
        ).with_for_update().first()

        if not old_record or old_record.family_id != family_id:
            return error_response("Refresh token not recognized", 401)

        if old_record.is_revoked:
            # Reuse of a rotated token: revoke every token in its family.
            family_records = session.query(RefreshToken).filter_by(
                family_id=family_id
            ).with_for_update().all()
            for record in family_records:
                record.is_revoked = True
            session.commit()
            return error_response("Refresh token reuse detected. Session revoked.", 401)

        if old_record.expires_at <= utc_now():
            return error_response("Refresh token expired", 401)

        user = session.get(User, user_id)
        if not user or not user.is_active:
            return error_response("User not found or inactive", 401)

        old_record.is_revoked = True

        new_access_expiry = utc_now() + timedelta(minutes=ACCESS_TOKEN_MINUTES)
        new_refresh_expiry = utc_now() + timedelta(days=REFRESH_TOKEN_DAYS)
        new_access_jti = str(uuid.uuid4())
        new_refresh_jti = str(uuid.uuid4())

        new_access = create_jwt(
            user, "access", new_access_jti, family_id, new_access_expiry
        )
        new_refresh = create_jwt(
            user, "refresh", new_refresh_jti, family_id, new_refresh_expiry
        )

        session.add(RefreshToken(
            user_id=user.id,
            jti=new_refresh_jti,
            family_id=family_id,
            expires_at=new_refresh_expiry,
        ))
        session.commit()

        csrf_token = generate_csrf_token(family_id)
        response = make_response(
            {"message": "Tokens refreshed successfully"}, 200
        )
        return set_auth_cookies(response, new_access, new_refresh, csrf_token)
    except Exception:
        session.rollback()
        app.logger.exception("Token refresh failed")
        return error_response("Token refresh failed", 500)
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Logout — revoke the refresh family and current access token
# ---------------------------------------------------------------------------

@app.post("/api/logout")
def logout():
    raw_refresh = request.cookies.get("refresh_token")
    if not raw_refresh:
        response = make_response({"message": "Logged out"}, 200)
        return clear_auth_cookies(response)

    try:
        refresh_claims = decode_jwt(raw_refresh, "refresh")
    except jwt.InvalidTokenError:
        response = make_response({"message": "Logged out"}, 200)
        return clear_auth_cookies(response)

    user_id = refresh_claims["user_id"]
    refresh_jti = refresh_claims["jti"]
    family_id = refresh_claims["family_id"]

    access_jti = None
    access_expiry = None
    raw_access = request.cookies.get("access_token")
    if raw_access:
        try:
            access_claims = decode_jwt(raw_access, "access")
            if (
                access_claims.get("user_id") == user_id
                and access_claims.get("family_id") == family_id
            ):
                access_jti = access_claims["jti"]
                access_expiry = datetime.fromtimestamp(
                    access_claims["exp"], tz=timezone.utc
                )
        except jwt.InvalidTokenError:
            # Access may have expired; refresh-family revocation still logs out.
            pass

    session = SessionLocal()
    try:
        record = session.query(RefreshToken).filter_by(
            jti=refresh_jti,
            user_id=user_id,
            family_id=family_id,
        ).with_for_update().first()

        if record and not record.is_revoked:
            family_records = session.query(RefreshToken).filter_by(
                family_id=family_id
            ).with_for_update().all()
            for item in family_records:
                item.is_revoked = True

        if access_jti and access_expiry and access_expiry > utc_now():
            already_revoked = session.query(RevokedAccessToken).filter_by(
                jti=access_jti
            ).first()
            if not already_revoked:
                session.add(RevokedAccessToken(
                    jti=access_jti,
                    expires_at=access_expiry,
                ))

        session.commit()
        response = make_response({"message": "Logout successful"}, 200)
        return clear_auth_cookies(response)
    except Exception:
        session.rollback()
        app.logger.exception("Logout failed")
        return error_response("Logout failed", 500)
    finally:
        session.close()


# ---------------------------------------------------------------------------
# CSRF bootstrap endpoint
# ---------------------------------------------------------------------------

@app.get("/api/csrf-token")
@limiter.limit("30 per minute")
def get_csrf_token():
    raw_refresh = request.cookies.get("refresh_token")

    if not raw_refresh:
        csrf_token = generate_pre_auth_csrf_token()
    else:
        try:
            claims = decode_jwt(raw_refresh, "refresh")
        except jwt.ExpiredSignatureError:
            return error_response("Refresh token expired", 401)
        except jwt.InvalidTokenError:
            return error_response("Invalid refresh token", 401)

        session = SessionLocal()
        try:
            record = session.query(RefreshToken).filter_by(
                jti=claims["jti"],
                user_id=claims["user_id"],
                family_id=claims["family_id"],
            ).first()
            user = session.get(User, claims["user_id"])
            if (
                not record or record.is_revoked
                or record.expires_at <= utc_now()
                or not user or not user.is_active
            ):
                return error_response("Refresh session is not active", 401)
        finally:
            session.close()

        csrf_token = generate_csrf_token(claims["family_id"])

    response = make_response({"message": "CSRF token generated"}, 200)
    response.set_cookie(
        "csrf_token",
        csrf_token,
        max_age=REFRESH_TOKEN_DAYS * 24 * 60 * 60,
        httponly=False,
        secure=COOKIE_SECURE,
        samesite=COOKIE_SAMESITE,
        path=COOKIE_PATH,
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return response


# ---------------------------------------------------------------------------
# Development server only
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    # Do not use Flask's development server for production deployment.
    app.run(debug=FLASK_DEBUG)
