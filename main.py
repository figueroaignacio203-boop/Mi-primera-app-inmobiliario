import os
import secrets
import sqlite3
import jwt
import bcrypt
from datetime import datetime, timedelta
from typing import Optional, List
from fastapi import FastAPI, Depends, HTTPException, status, Security, UploadFile, File, Form, Query
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, StreamingResponse, JSONResponse
from pydantic import BaseModel, Field
import io
import qrcode
import openpyxl
from openpyxl.styles import Font, Alignment, PatternFill, Border, Side
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

from database.connection import get_db_connection, init_db
from utils.pdf import generate_sale_pdf
from utils.whatsapp import send_whatsapp_notification

# Initialize FastAPI App
app = FastAPI(title="Sistema Inmobiliario Premium", version="1.0")

# Security configurations
JWT_SECRET = os.environ.get("JWT_SECRET", "super_secret_real_estate_key_12345!@#")
JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 600 # 10 hours for daily session

security = HTTPBearer()

# Enable CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Ensure directories exist
os.makedirs("media/properties", exist_ok=True)
os.makedirs("media/receipts", exist_ok=True)
os.makedirs("media/documents", exist_ok=True)
os.makedirs("static", exist_ok=True)

# Helper function to hash passwords
def get_password_hash(password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

# Helper function to verify passwords
def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))
    except Exception:
        return False

# Create JWT token
def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return encoded_jwt

# Get current user from token
def get_current_user(credentials: HTTPAuthorizationCredentials = Security(security)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        username: str = payload.get("sub")
        role: str = payload.get("role")
        user_id: int = payload.get("id")
        name: str = payload.get("name")
        if username is None or role is None or user_id is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token details")
        return {"id": user_id, "username": username, "role": role, "name": name}
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

# Helper function to log actions
def log_activity(user_id: Optional[int], action: str, details: str, ip: str = "127.0.0.1"):
    conn = get_db_connection()
    try:
        conn.execute(
            "INSERT INTO activity_logs (user_id, action, details, ip_address) VALUES (?, ?, ?, ?);",
            (user_id, action, details, ip)
        )
        conn.commit()
    except Exception as e:
        print(f"Failed to log activity: {e}")
    finally:
        conn.close()

# Pydantic models for request bodies
class LoginRequest(BaseModel):
    username: str
    password: str

class PasswordRecoveryRequest(BaseModel):
    username: str

class UserCreateRequest(BaseModel):
    username: str
    password: str
    name: str
    role: str

class UserUpdateRequest(BaseModel):
    name: str
    role: str
    status: str
    password: Optional[str] = None

class PropertyCreateRequest(BaseModel):
    code: str
    type: str
    operation: str
    province: str
    address: str
    description: Optional[str] = ""
    area: int
    price: float
    owner_name: str
    owner_phone: Optional[str] = ""
    owner_email: Optional[str] = ""

class ClientCreateRequest(BaseModel):
    name: str
    document_id: str
    email: Optional[str] = ""
    phone: Optional[str] = ""
    address: Optional[str] = ""

class SaleCreateRequest(BaseModel):
    property_id: int
    client_id: int
    final_price: float

# ================= AUTH ENDPOINTS =================

@app.post("/api/auth/login")
def login(req: LoginRequest):
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?;", (req.username.strip().lower(),))
        user = cursor.fetchone()
        
        if not user:
            log_activity(None, "LOGIN_FAILED", f"Username: {req.username} (not found)")
            raise HTTPException(status_code=400, detail="Usuario o contraseña incorrectos")
            
        if user['status'] != 'active':
            log_activity(user['id'], "LOGIN_BLOCKED", "User is inactive")
            raise HTTPException(status_code=400, detail="Usuario inactivo. Contacte al administrador.")
            
        if not verify_password(req.password, user['password_hash']):
            log_activity(user['id'], "LOGIN_FAILED", f"Username: {req.username} (wrong password)")
            raise HTTPException(status_code=400, detail="Usuario o contraseña incorrectos")
            
        # Create token
        access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
        token = create_access_token(
            data={"sub": user['username'], "role": user['role'], "id": user['id'], "name": user['name']},
            expires_delta=access_token_expires
        )
        
        log_activity(user['id'], "LOGIN_SUCCESS", "Logged in successfully")
        return {
            "access_token": token,
            "token_type": "bearer",
            "user": {
                "id": user['id'],
                "username": user['username'],
                "role": user['role'],
                "name": user['name']
            }
        }
    finally:
        conn.close()

@app.get("/api/auth/profile")
def get_profile(current_user: dict = Depends(get_current_user)):
    return current_user

@app.post("/api/auth/recover-password")
def recover_password(req: PasswordRecoveryRequest):
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?;", (req.username.strip().lower(),))
        user = cursor.fetchone()
        
        if not user:
            raise HTTPException(status_code=404, detail="Usuario no encontrado")
            
        # Simulate password recovery
        # In a real app we'd send an email. We will log the recovery link to terminal/logs.
        reset_token = secrets.token_hex(16)
        log_msg = f"[PASSWORD RECOVERY]: Solicitado por {user['name']}. Token generado: {reset_token}. Enlace ficticio: http://localhost:8000/reset-password?token={reset_token}"
        print(log_msg)
        
        log_activity(user['id'], "PASSWORD_RECOVERY_REQUESTED", "Recovery link generated")
        return {"success": True, "message": "Si el usuario existe, se ha enviado un correo con las instrucciones para restablecer su contraseña."}
    finally:
        conn.close()

# ================= USER ENDPOINTS (ADMIN ONLY) =================

@app.get("/api/users")
def list_users(current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Permiso denegado. Exclusivo para Administrador.")
        
    conn = get_db_connection()
    try:
        users = conn.execute("SELECT id, username, role, name, status, created_at FROM users;").fetchall()
        return [dict(u) for u in users]
    finally:
        conn.close()

@app.post("/api/users/create")
def create_user(req: UserCreateRequest, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Permiso denegado. Exclusivo para Administrador.")
        
    conn = get_db_connection()
    try:
        # Check if username exists
        exists = conn.execute("SELECT id FROM users WHERE username = ?;", (req.username.strip().lower(),)).fetchone()
        if exists:
            raise HTTPException(status_code=400, detail="El nombre de usuario ya está registrado")
            
        hashed = get_password_hash(req.password)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO users (username, password_hash, role, name, status) VALUES (?, ?, ?, ?, 'active');",
            (req.username.strip().lower(), hashed, req.role, req.name)
        )
        conn.commit()
        
        new_id = cursor.lastrowid
        log_activity(current_user["id"], "USER_CREATED", f"Created user: {req.username} (ID: {new_id})")
        return {"success": True, "message": "Usuario creado correctamente", "user_id": new_id}
    except Exception as e:
        if isinstance(e, HTTPException): raise e
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()

@app.put("/api/users/{id}")
def update_user(id: int, req: UserUpdateRequest, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Permiso denegado. Exclusivo para Administrador.")
        
    conn = get_db_connection()
    try:
        # Check user exists
        user = conn.execute("SELECT * FROM users WHERE id = ?;", (id,)).fetchone()
        if not user:
            raise HTTPException(status_code=404, detail="Usuario no encontrado")
            
        # Prevent self-deactivation of the main admin user
        if id == current_user["id"] and req.status == 'inactive':
            raise HTTPException(status_code=400, detail="No puedes desactivar tu propia cuenta de administrador.")
            
        cursor = conn.cursor()
        if req.password:
            hashed = get_password_hash(req.password)
            cursor.execute(
                "UPDATE users SET name = ?, role = ?, status = ?, password_hash = ? WHERE id = ?;",
                (req.name, req.role, req.status, hashed, id)
            )
        else:
            cursor.execute(
                "UPDATE users SET name = ?, role = ?, status = ? WHERE id = ?;",
                (req.name, req.role, req.status, id)
            )
        conn.commit()
        
        log_activity(current_user["id"], "USER_UPDATED", f"Updated user ID: {id}")
        return {"success": True, "message": "Usuario actualizado correctamente"}
    finally:
        conn.close()

@app.delete("/api/users/{id}")
def delete_user(id: int, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Permiso denegado. Exclusivo para Administrador.")
        
    if id == current_user["id"]:
        raise HTTPException(status_code=400, detail="No puedes eliminar tu propia cuenta de administrador.")
        
    conn = get_db_connection()
    try:
        user = conn.execute("SELECT * FROM users WHERE id = ?;", (id,)).fetchone()
        if not user:
            raise HTTPException(status_code=404, detail="Usuario no encontrado")
            
        # Delete user
        conn.execute("DELETE FROM users WHERE id = ?;", (id,))
        conn.commit()
        
        log_activity(current_user["id"], "USER_DELETED", f"Deleted user ID: {id} ({user['username']})")
        return {"success": True, "message": "Usuario eliminado permanentemente"}
    finally:
        conn.close()

# ================= PROPERTY ENDPOINTS =================

@app.get("/api/properties")
def list_properties(
    code: Optional[str] = None,
    province: Optional[str] = None,
    type: Optional[str] = None,
    status_p: Optional[str] = None,
    owner_name: Optional[str] = None,
    price_min: Optional[float] = None,
    price_max: Optional[float] = None,
    limit: int = 10,
    offset: int = 0,
    current_user: dict = Depends(get_current_user)
):
    conn = get_db_connection()
    try:
        # Build query
        query = "SELECT * FROM properties WHERE deleted_at IS NULL"
        params = []
        
        if code:
            query += " AND code LIKE ?"
            params.append(f"%{code.strip()}%")
        if province:
            query += " AND province LIKE ?"
            params.append(f"%{province.strip()}%")
        if type:
            query += " AND type = ?"
            params.append(type.strip())
        if status_p:
            query += " AND status = ?"
            params.append(status_p.strip())
        if owner_name:
            query += " AND owner_name LIKE ?"
            params.append(f"%{owner_name.strip()}%")
        if price_min is not None:
            query += " AND price >= ?"
            params.append(price_min)
        if price_max is not None:
            query += " AND price <= ?"
            params.append(price_max)
            
        # Get count
        count_query = query.replace("SELECT *", "SELECT COUNT(*) as total")
        total = conn.execute(count_query, params).fetchone()['total']
        
        # Add ordering and pagination
        query += " ORDER BY code ASC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        
        properties = conn.execute(query, params).fetchall()
        
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "items": [dict(p) for p in properties]
        }
    finally:
        conn.close()

@app.get("/api/properties/{id}")
def get_property(id: int, current_user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    try:
        prop = conn.execute("SELECT * FROM properties WHERE id = ? AND deleted_at IS NULL;", (id,)).fetchone()
        if not prop:
            raise HTTPException(status_code=404, detail="Inmueble no encontrado o eliminado")
        return dict(prop)
    finally:
        conn.close()

@app.get("/api/properties/code/{code}")
def get_property_by_code(code: str, current_user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    try:
        prop = conn.execute("SELECT * FROM properties WHERE code = ? AND deleted_at IS NULL;", (code.strip().upper(),)).fetchone()
        if not prop:
            raise HTTPException(status_code=404, detail="Inmueble no encontrado")
        return dict(prop)
    finally:
        conn.close()

@app.post("/api/properties/create")
def create_property(req: PropertyCreateRequest, current_user: dict = Depends(get_current_user)):
    # Admins and employees can create
    conn = get_db_connection()
    try:
        # Check code is unique
        exists = conn.execute("SELECT id FROM properties WHERE code = ? AND deleted_at IS NULL;", (req.code.strip().upper(),)).fetchone()
        if exists:
            raise HTTPException(status_code=400, detail="El código de inmueble ya existe")
            
        cursor = conn.cursor()
        cursor.execute(
            """INSERT INTO properties 
               (code, type, operation, province, address, description, area, price, status, owner_name, owner_phone, owner_email)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Disponible', ?, ?, ?);""",
            (req.code.strip().upper(), req.type.strip(), req.operation.strip(), req.province.strip(), 
             req.address.strip(), req.description, req.area, req.price, 
             req.owner_name.strip(), req.owner_phone.strip() if req.owner_phone else "", req.owner_email.strip() if req.owner_email else "")
        )
        conn.commit()
        
        new_id = cursor.lastrowid
        log_activity(current_user["id"], "PROPERTY_CREATED", f"Created property {req.code} (ID: {new_id})")
        return {"success": True, "message": "Inmueble creado correctamente", "property_id": new_id}
    finally:
        conn.close()

@app.put("/api/properties/{id}")
def update_property(id: int, req: PropertyCreateRequest, current_user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    try:
        prop = conn.execute("SELECT * FROM properties WHERE id = ? AND deleted_at IS NULL;", (id,)).fetchone()
        if not prop:
            raise HTTPException(status_code=404, detail="Inmueble no encontrado")
            
        # Check if code is changing and already exists elsewhere
        code_upper = req.code.strip().upper()
        if prop['code'] != code_upper:
            exists = conn.execute("SELECT id FROM properties WHERE code = ? AND id != ? AND deleted_at IS NULL;", (code_upper, id)).fetchone()
            if exists:
                raise HTTPException(status_code=400, detail="El código de inmueble ya está asignado a otra propiedad")
                
        cursor = conn.cursor()
        cursor.execute(
            """UPDATE properties SET
               code = ?, type = ?, operation = ?, province = ?, address = ?, description = ?, 
               area = ?, price = ?, owner_name = ?, owner_phone = ?, owner_email = ?
               WHERE id = ?;""",
            (code_upper, req.type.strip(), req.operation.strip(), req.province.strip(), 
             req.address.strip(), req.description, req.area, req.price, 
             req.owner_name.strip(), req.owner_phone.strip() if req.owner_phone else "", req.owner_email.strip() if req.owner_email else "", id)
        )
        conn.commit()
        
        log_activity(current_user["id"], "PROPERTY_UPDATED", f"Updated property ID: {id} ({code_upper})")
        return {"success": True, "message": "Inmueble actualizado correctamente"}
    finally:
        conn.close()

@app.delete("/api/properties/{id}")
def delete_property(id: int, current_user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    try:
        prop = conn.execute("SELECT * FROM properties WHERE id = ? AND deleted_at IS NULL;", (id,)).fetchone()
        if not prop:
            raise HTTPException(status_code=404, detail="Inmueble no encontrado")
            
        # Perform logical delete
        conn.execute("UPDATE properties SET deleted_at = ? WHERE id = ?;", (datetime.now().strftime('%Y-%m-%d %H:%M:%S'), id))
        conn.commit()
        
        log_activity(current_user["id"], "PROPERTY_DELETED", f"Logical deleted property ID: {id} ({prop['code']})")
        return {"success": True, "message": "Inmueble eliminado correctamente (baja lógica)"}
    finally:
        conn.close()

@app.post("/api/properties/{id}/upload-image")
def upload_property_image(id: int, file: UploadFile = File(...), current_user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    try:
        prop = conn.execute("SELECT * FROM properties WHERE id = ? AND deleted_at IS NULL;", (id,)).fetchone()
        if not prop:
            raise HTTPException(status_code=404, detail="Inmueble no encontrado")
            
        # Validate file is an image
        ext = file.filename.split('.')[-1].lower()
        if ext not in ['jpg', 'jpeg', 'png', 'webp', 'gif']:
            raise HTTPException(status_code=400, detail="Archivo no soportado. Suba una imagen (jpg, png, webp, gif).")
            
        # Save file
        filename = f"prop_{id}_{secrets.token_hex(4)}.{ext}"
        filepath = os.path.join("media", "properties", filename)
        
        with open(filepath, "wb") as f:
            f.write(file.file.read())
            
        # Update DB property images list
        existing_images = prop['images']
        images_list = existing_images.split(',') if existing_images else []
        images_list.append(filename)
        new_images_str = ",".join(images_list)
        
        conn.execute("UPDATE properties SET images = ? WHERE id = ?;", (new_images_str, id))
        conn.commit()
        
        log_activity(current_user["id"], "PROPERTY_IMAGE_UPLOADED", f"Uploaded image {filename} for property ID: {id}")
        return {"success": True, "message": "Imagen subida correctamente", "filename": filename}
    finally:
        conn.close()

@app.get("/api/properties/{code}/qr")
def get_property_qr(code: str, current_user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    try:
        prop = conn.execute("SELECT code, type, province FROM properties WHERE code = ? AND deleted_at IS NULL;", (code.upper().strip(),)).fetchone()
        if not prop:
            raise HTTPException(status_code=404, detail="Inmueble no encontrado")
            
        # Build QR code containing a mock deep-link or detail page URL
        # For browser actions, we can point it to #properties/detail/CODE in the SPA!
        qr_content = f"inmobiliaria://propiedad/{prop['code']}"
        
        # Import qrcode utility
        qr = qrcode.QRCode(version=1, box_size=10, border=1)
        qr.add_data(qr_content)
        qr.make(fit=True)
        img = qr.make_image(fill_color="#0f172a", back_color="white")
        
        img_bytes = io.BytesIO()
        img.save(img_bytes, format='PNG')
        img_bytes.seek(0)
        
        return StreamingResponse(img_bytes, media_type="image/png")
    finally:
        conn.close()

# ================= CLIENT ENDPOINTS =================

@app.get("/api/clients")
def list_clients(current_user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    try:
        clients = conn.execute("SELECT * FROM clients ORDER BY name ASC;").fetchall()
        return [dict(c) for c in clients]
    finally:
        conn.close()

@app.get("/api/clients/{id}")
def get_client(id: int, current_user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    try:
        client = conn.execute("SELECT * FROM clients WHERE id = ?;", (id,)).fetchone()
        if not client:
            raise HTTPException(status_code=404, detail="Cliente no encontrado")
        return dict(client)
    finally:
        conn.close()

@app.post("/api/clients/create")
def create_client(req: ClientCreateRequest, current_user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    try:
        # Check document ID uniqueness
        exists = conn.execute("SELECT id FROM clients WHERE document_id = ?;", (req.document_id.strip(),)).fetchone()
        if exists:
            raise HTTPException(status_code=400, detail="El documento DNI/CUIT ya está registrado")
            
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO clients (name, document_id, email, phone, address) VALUES (?, ?, ?, ?, ?);",
            (req.name.strip(), req.document_id.strip(), req.email.strip() if req.email else "", 
             req.phone.strip() if req.phone else "", req.address.strip() if req.address else "")
        )
        conn.commit()
        
        new_id = cursor.lastrowid
        log_activity(current_user["id"], "CLIENT_CREATED", f"Created client: {req.name} (ID: {new_id})")
        return {"success": True, "message": "Cliente registrado correctamente", "client_id": new_id}
    finally:
        conn.close()

@app.put("/api/clients/{id}")
def update_client(id: int, req: ClientCreateRequest, current_user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    try:
        client = conn.execute("SELECT * FROM clients WHERE id = ?;", (id,)).fetchone()
        if not client:
            raise HTTPException(status_code=404, detail="Cliente no encontrado")
            
        # Check document ID uniqueness
        doc_id = req.document_id.strip()
        if client['document_id'] != doc_id:
            exists = conn.execute("SELECT id FROM clients WHERE document_id = ? AND id != ?;", (doc_id, id)).fetchone()
            if exists:
                raise HTTPException(status_code=400, detail="El documento DNI/CUIT ya pertenece a otro cliente")
                
        cursor = conn.cursor()
        cursor.execute(
            """UPDATE clients SET
               name = ?, document_id = ?, email = ?, phone = ?, address = ?, updated_at = ?
               WHERE id = ?;""",
            (req.name.strip(), doc_id, req.email.strip() if req.email else "", 
             req.phone.strip() if req.phone else "", req.address.strip() if req.address else "", 
             datetime.now().strftime('%Y-%m-%d %H:%M:%S'), id)
        )
        conn.commit()
        
        log_activity(current_user["id"], "CLIENT_UPDATED", f"Updated client ID: {id} ({req.name})")
        return {"success": True, "message": "Cliente actualizado correctamente"}
    finally:
        conn.close()

@app.post("/api/clients/{id}/upload-document")
def upload_client_document(id: int, file: UploadFile = File(...), current_user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    try:
        client = conn.execute("SELECT * FROM clients WHERE id = ?;", (id,)).fetchone()
        if not client:
            raise HTTPException(status_code=404, detail="Cliente no encontrado")
            
        # Save document file
        ext = file.filename.split('.')[-1].lower()
        filename = f"doc_{id}_{secrets.token_hex(4)}.{ext}"
        filepath = os.path.join("media", "documents", filename)
        
        with open(filepath, "wb") as f:
            f.write(file.file.read())
            
        conn.execute("UPDATE clients SET documentation_path = ? WHERE id = ?;", (filename, id))
        conn.commit()
        
        log_activity(current_user["id"], "CLIENT_DOC_UPLOADED", f"Uploaded document {filename} for client ID: {id}")
        return {"success": True, "message": "Documentación subida correctamente", "filename": filename}
    finally:
        conn.close()

@app.get("/api/clients/{id}/history")
def get_client_history(id: int, current_user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    try:
        # Check client exists
        client = conn.execute("SELECT id, name FROM clients WHERE id = ?;", (id,)).fetchone()
        if not client:
            raise HTTPException(status_code=404, detail="Cliente no encontrado")
            
        # Fetch sales where client is the buyer
        sales = conn.execute(
            """SELECT s.*, p.code as property_code, p.type as property_type, p.province as property_province, u.name as agent_name
               FROM sales s
               JOIN properties p ON s.property_id = p.id
               JOIN users u ON s.user_id = u.id
               WHERE s.client_id = ?
               ORDER BY s.sale_date DESC;""",
            (id,)
        ).fetchall()
        
        return {
            "client": dict(client),
            "operations": [dict(s) for s in sales]
        }
    finally:
        conn.close()

# ================= SALES ENDPOINTS =================

@app.get("/api/sales")
def list_sales(current_user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    try:
        # Employees see only their operations, admin sees all
        if current_user["role"] == "admin":
            sales = conn.execute(
                """SELECT s.*, p.code as property_code, p.type as property_type, p.province as property_province,
                          c.name as client_name, c.document_id as client_document, u.name as agent_name
                   FROM sales s
                   JOIN properties p ON s.property_id = p.id
                   JOIN clients c ON s.client_id = c.id
                   JOIN users u ON s.user_id = u.id
                   ORDER BY s.sale_date DESC;"""
            ).fetchall()
        else:
            sales = conn.execute(
                """SELECT s.*, p.code as property_code, p.type as property_type, p.province as property_province,
                          c.name as client_name, c.document_id as client_document, u.name as agent_name
                   FROM sales s
                   JOIN properties p ON s.property_id = p.id
                   JOIN clients c ON s.client_id = c.id
                   JOIN users u ON s.user_id = u.id
                   WHERE s.user_id = ?
                   ORDER BY s.sale_date DESC;""",
                (current_user["id"],)
            ).fetchall()
            
        return [dict(s) for s in sales]
    finally:
        conn.close()

@app.post("/api/sales/create")
def create_sale(req: SaleCreateRequest, current_user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    try:
        # Check property availability
        prop = conn.execute("SELECT * FROM properties WHERE id = ? AND deleted_at IS NULL;", (req.property_id,)).fetchone()
        if not prop:
            raise HTTPException(status_code=404, detail="Inmueble no encontrado")
        if prop['status'] != 'Disponible':
            raise HTTPException(status_code=400, detail=f"El inmueble no está disponible (Estado actual: {prop['status']})")
            
        # Check client exists
        client = conn.execute("SELECT * FROM clients WHERE id = ?;", (req.client_id,)).fetchone()
        if not client:
            raise HTTPException(status_code=404, detail="Cliente no encontrado")
            
        # Generate unique operation number: OP-YYYYMMDD-ID
        # Let's count sales for the day to generate sequential suffix or just use the property ID
        date_compact = datetime.now().strftime("%Y%m%d")
        op_num = f"OP-{date_compact}-{prop['id']:05d}"
        
        # Build sale record
        sale_date = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        pdf_filename = f"{op_num}.pdf"
        pdf_path = f"media/receipts/{pdf_filename}"
        
        cursor = conn.cursor()
        
        # Start transaction
        cursor.execute("BEGIN TRANSACTION;")
        
        # 1. Update property status
        cursor.execute("UPDATE properties SET status = 'Vendido' WHERE id = ?;", (req.property_id,))
        
        # 2. Insert sale
        cursor.execute(
            """INSERT INTO sales (operation_number, property_id, client_id, user_id, final_price, sale_date, pdf_path)
               VALUES (?, ?, ?, ?, ?, ?, ?);""",
            (op_num, req.property_id, req.client_id, current_user["id"], req.final_price, sale_date, pdf_path)
        )
        sale_id = cursor.lastrowid
        
        conn.commit()
        
        # Compile sale data for PDF generation and WhatsApp notification
        sale_payload = {
            'operation_number': op_num,
            'sale_date': sale_date,
            'client_name': client['name'],
            'client_document': client['document_id'],
            'client_phone': client['phone'],
            'client_email': client['email'],
            'property_code': prop['code'],
            'property_type': prop['type'],
            'property_address': prop['address'],
            'property_province': prop['province'],
            'property_area': prop['area'],
            'agent_name': current_user['name'],
            'final_price': req.final_price
        }
        
        # 3. Generate PDF Comprobante automatically
        try:
            generate_sale_pdf(sale_payload, pdf_path)
            pdf_generated = True
        except Exception as pdf_err:
            print(f"Error generating PDF: {pdf_err}")
            pdf_generated = False
            
        # 4. Trigger WhatsApp Message
        wa_result = {}
        try:
            wa_result = send_whatsapp_notification(sale_payload)
        except Exception as wa_err:
            print(f"Error sending WhatsApp notification: {wa_err}")
            wa_result = {"success": False, "error": str(wa_err)}
            
        log_activity(current_user["id"], "SALE_REGISTERED", f"Registered sale {op_num} (ID: {sale_id})")
        
        return {
            "success": True,
            "message": "Operación de venta registrada correctamente",
            "sale_id": sale_id,
            "operation_number": op_num,
            "pdf_generated": pdf_generated,
            "pdf_url": f"/media/receipts/{pdf_filename}",
            "whatsapp": wa_result
        }
    except Exception as e:
        conn.rollback()
        if isinstance(e, HTTPException): raise e
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        conn.close()

@app.get("/api/sales/verify/{op_num}")
def verify_sale_operation(op_num: str, current_user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    try:
        sale = conn.execute(
            """SELECT s.*, p.code as property_code, p.type as property_type, p.province as property_province, p.address as property_address,
                      c.name as client_name, c.document_id as client_document, u.name as agent_name
               FROM sales s
               JOIN properties p ON s.property_id = p.id
               JOIN clients c ON s.client_id = c.id
               JOIN users u ON s.user_id = u.id
               WHERE s.operation_number = ?;""",
            (op_num.strip().upper(),)
        ).fetchone()
        
        if not sale:
            raise HTTPException(status_code=404, detail="Operación no encontrada")
            
        # Return complete detail
        return dict(sale)
    finally:
        conn.close()

# ================= REPORTS & STATISTICS =================

@app.get("/api/reports/dashboard")
def get_dashboard_stats(current_user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    try:
        # Total Sales Value
        total_sales_value = conn.execute("SELECT SUM(final_price) as sum FROM sales;").fetchone()['sum'] or 0.0
        
        # Sold count
        sold_count = conn.execute("SELECT COUNT(*) as count FROM properties WHERE status = 'Vendido' AND deleted_at IS NULL;").fetchone()['count']
        
        # Available properties count
        available_count = conn.execute("SELECT COUNT(*) as count FROM properties WHERE status = 'Disponible' AND deleted_at IS NULL;").fetchone()['count']
        
        # Clients count
        clients_count = conn.execute("SELECT COUNT(*) as count FROM clients;").fetchone()['count']
        
        # Recent operations list (last 10)
        recent_sales = conn.execute(
            """SELECT s.operation_number, s.final_price, s.sale_date, p.code as property_code,
                      c.name as client_name, u.name as agent_name
               FROM sales s
               JOIN properties p ON s.property_id = p.id
               JOIN clients c ON s.client_id = c.id
               JOIN users u ON s.user_id = u.id
               ORDER BY s.sale_date DESC LIMIT 10;"""
        ).fetchall()
        
        return {
            "total_sales_value": total_sales_value,
            "sold_count": sold_count,
            "available_count": available_count,
            "clients_count": clients_count,
            "recent_operations": [dict(s) for s in recent_sales]
        }
    finally:
        conn.close()

@app.get("/api/reports/sales-by-employee")
def get_sales_by_employee(current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Permiso denegado. Exclusivo para Administrador.")
        
    conn = get_db_connection()
    try:
        results = conn.execute(
            """SELECT u.name as agent_name, COUNT(s.id) as sales_count, SUM(s.final_price) as total_value
               FROM users u
               LEFT JOIN sales s ON s.user_id = u.id
               WHERE u.role = 'employee'
               GROUP BY u.id
               ORDER BY total_value DESC;"""
        ).fetchall()
        return [dict(r) for r in results]
    finally:
        conn.close()

@app.get("/api/reports/sales-by-period")
def get_sales_by_period(current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Permiso denegado. Exclusivo para Administrador.")
        
    conn = get_db_connection()
    try:
        # Grouped by year-month for line chart
        # sqlite strftime('%Y-%m', date)
        results = conn.execute(
            """SELECT strftime('%Y-%m', sale_date) as period, COUNT(id) as sales_count, SUM(final_price) as total_value
               FROM sales
               GROUP BY period
               ORDER BY period ASC;"""
        ).fetchall()
        return [dict(r) for r in results]
    finally:
        conn.close()

@app.get("/api/reports/export-excel")
def export_sales_excel(current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Permiso denegado. Exclusivo para Administrador.")
        
    conn = get_db_connection()
    try:
        sales = conn.execute(
            """SELECT s.operation_number, s.sale_date, p.code as property_code, p.type as property_type, p.province as property_province,
                      c.name as client_name, c.document_id as client_document, u.name as agent_name, s.final_price
               FROM sales s
               JOIN properties p ON s.property_id = p.id
               JOIN clients c ON s.client_id = c.id
               JOIN users u ON s.user_id = u.id
               ORDER BY s.sale_date DESC;"""
        ).fetchall()
        
        # Create Excel workbook
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Reporte de Ventas"
        
        # Stylings
        font_header = Font(name='Arial', size=11, bold=True, color='FFFFFF')
        fill_header = PatternFill(start_color='0F172A', end_color='0F172A', fill_type='solid')
        align_center = Alignment(horizontal='center', vertical='center')
        align_right = Alignment(horizontal='right', vertical='center')
        border_thin = Border(
            left=Side(style='thin', color='CBD5E1'),
            right=Side(style='thin', color='CBD5E1'),
            top=Side(style='thin', color='CBD5E1'),
            bottom=Side(style='thin', color='CBD5E1')
        )
        
        headers = [
            "Número Operación", "Fecha Venta", "Código Inmueble", "Tipo Inmueble", 
            "Provincia", "Cliente", "DNI/CUIT", "Vendedor", "Importe Final"
        ]
        
        # Write headers
        ws.append(headers)
        for col_idx in range(1, len(headers) + 1):
            cell = ws.cell(row=1, column=col_idx)
            cell.font = font_header
            cell.fill = fill_header
            cell.alignment = align_center
            cell.border = border_thin
            
        # Write data rows
        total_sum = 0.0
        for s in sales:
            row_data = [
                s['operation_number'],
                s['sale_date'],
                s['property_code'],
                s['property_type'],
                s['property_province'],
                s['client_name'],
                s['client_document'],
                s['agent_name'],
                s['final_price']
            ]
            ws.append(row_data)
            total_sum += s['final_price']
            
            # Format price and borders
            curr_row = ws.max_row
            ws.cell(row=curr_row, column=9).number_format = '$#,##0.00'
            ws.cell(row=curr_row, column=9).alignment = align_right
            for col_idx in range(1, len(headers) + 1):
                ws.cell(row=curr_row, column=col_idx).border = border_thin
                
        # Total Summary Row
        ws.append([]) # Empty spacer row
        total_row_idx = ws.max_row + 1
        ws.cell(row=total_row_idx, column=8, value="TOTAL GENERAL:").font = Font(name='Arial', size=11, bold=True)
        ws.cell(row=total_row_idx, column=8).alignment = align_right
        
        ws.cell(row=total_row_idx, column=9, value=total_sum).font = Font(name='Arial', size=11, bold=True)
        ws.cell(row=total_row_idx, column=9).number_format = '$#,##0.00'
        ws.cell(row=total_row_idx, column=9).alignment = align_right
        ws.cell(row=total_row_idx, column=9).border = border_thin
        
        # Auto-adjust column widths
        for col in ws.columns:
            max_len = 0
            col_letter = openpyxl.utils.get_column_letter(col[0].column)
            for cell in col:
                val_str = str(cell.value or '')
                if len(val_str) > max_len:
                    max_len = len(val_str)
            ws.column_dimensions[col_letter].width = max(max_len + 3, 12)
            
        # Write to byte stream
        file_stream = io.BytesIO()
        wb.save(file_stream)
        file_stream.seek(0)
        
        headers_resp = {
            'Content-Disposition': 'attachment; filename="reporte_ventas.xlsx"'
        }
        return StreamingResponse(file_stream, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", headers=headers_resp)
        
    finally:
        conn.close()

@app.get("/api/reports/export-pdf")
def export_sales_pdf(current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Permiso denegado. Exclusivo para Administrador.")
        
    conn = get_db_connection()
    try:
        sales = conn.execute(
            """SELECT s.operation_number, s.sale_date, p.code as property_code, p.type as property_type,
                      c.name as client_name, u.name as agent_name, s.final_price
               FROM sales s
               JOIN properties p ON s.property_id = p.id
               JOIN clients c ON s.client_id = c.id
               JOIN users u ON s.user_id = u.id
               ORDER BY s.sale_date DESC;"""
        ).fetchall()
        
        # Generate PDF into memory stream
        pdf_buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            pdf_buffer,
            pagesize=letter,
            rightMargin=30, leftMargin=30, topMargin=40, bottomMargin=40
        )
        
        story = []
        styles = getSampleStyleSheet()
        
        # Styles
        title_style = ParagraphStyle(
            'ReportTitle',
            parent=styles['Normal'],
            fontName='Helvetica-Bold',
            fontSize=18,
            textColor=colors.HexColor('#0f172a'),
            spaceAfter=4
        )
        
        subtitle_style = ParagraphStyle(
            'ReportSubtitle',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=10,
            textColor=colors.HexColor('#64748b'),
            spaceAfter=20
        )
        
        cell_style = ParagraphStyle(
            'CellText',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=8,
            textColor=colors.HexColor('#334155'),
            leading=10
        )
        
        cell_bold = ParagraphStyle(
            'CellBold',
            parent=cell_style,
            fontName='Helvetica-Bold'
        )
        
        story.append(Paragraph("INMOBILIARIA PREMIUM - REPORTE DE VENTAS", title_style))
        story.append(Paragraph(f"Reporte generado el {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} - Total Operaciones: {len(sales)}", subtitle_style))
        
        # Build Table
        table_data = [
            [
                Paragraph("<b>Operación</b>", cell_bold),
                Paragraph("<b>Fecha Venta</b>", cell_bold),
                Paragraph("<b>Propiedad</b>", cell_bold),
                Paragraph("<b>Tipo</b>", cell_bold),
                Paragraph("<b>Cliente</b>", cell_bold),
                Paragraph("<b>Vendedor</b>", cell_bold),
                Paragraph("<b>Importe</b>", cell_bold)
            ]
        ]
        
        total_sum = 0.0
        for s in sales:
            total_sum += s['final_price']
            table_data.append([
                Paragraph(s['operation_number'], cell_style),
                Paragraph(s['sale_date'][:10], cell_style),
                Paragraph(s['property_code'], cell_style),
                Paragraph(s['property_type'], cell_style),
                Paragraph(s['client_name'], cell_style),
                Paragraph(s['agent_name'], cell_style),
                Paragraph(f"${s['final_price']:,.2f}", cell_bold)
            ])
            
        # Summary row
        table_data.append([
            Paragraph("<b>TOTAL GENERAL</b>", cell_bold),
            "", "", "", "", "",
            Paragraph(f"<b>${total_sum:,.2f}</b>", cell_bold)
        ])
        
        report_table = Table(table_data, colWidths=[95, 60, 60, 55, 110, 80, 85])
        report_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#0f172a')),
            ('TEXTCOLOR', (0,0), (-1,0), colors.white),
            ('BOTTOMPADDING', (0,0), (-1,0), 6),
            ('TOPPADDING', (0,0), (-1,0), 6),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#cbd5e1')),
            ('ROWBACKGROUNDS', (0,1), (-1,-2), [colors.white, colors.HexColor('#f8fafc')]),
            ('BACKGROUND', (0,-1), (-1,-1), colors.HexColor('#e2e8f0')),
            ('SPAN', (0,-1), (5,-1)),
        ]))
        
        # Fix text colors for header since we placed white text in table style, but ParagraphStyle has HexColor
        # Actually it's cleaner to create a header cell style
        header_cell_style = ParagraphStyle(
            'HeaderCellText',
            parent=cell_bold,
            textColor=colors.white
        )
        table_data[0] = [
            Paragraph("<b>Operación</b>", header_cell_style),
            Paragraph("<b>Fecha Venta</b>", header_cell_style),
            Paragraph("<b>Propiedad</b>", header_cell_style),
            Paragraph("<b>Tipo</b>", header_cell_style),
            Paragraph("<b>Cliente</b>", header_cell_style),
            Paragraph("<b>Vendedor</b>", header_cell_style),
            Paragraph("<b>Importe</b>", header_cell_style)
        ]
        
        story.append(report_table)
        doc.build(story)
        
        pdf_buffer.seek(0)
        
        headers_resp = {
            'Content-Disposition': 'attachment; filename="reporte_ventas.pdf"'
        }
        return StreamingResponse(pdf_buffer, media_type="application/pdf", headers=headers_resp)
    finally:
        conn.close()

# ================= ACTIVITY LOGS =================

@app.get("/api/logs")
def list_logs(current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Permiso denegado. Exclusivo para Administrador.")
        
    conn = get_db_connection()
    try:
        logs = conn.execute(
            """SELECT l.*, u.username, u.name as user_fullname 
               FROM activity_logs l
               LEFT JOIN users u ON l.user_id = u.id
               ORDER BY l.created_at DESC LIMIT 100;"""
        ).fetchall()
        return [dict(l) for l in logs]
    finally:
        conn.close()

# ================= STATIC & ROOT FILE ROUTING =================

@app.get("/")
def serve_index():
    # Serves the main SPA index file
    index_path = os.path.join("static", "index.html")
    if os.path.exists(index_path):
        return FileResponse(index_path)
    return JSONResponse(status_code=404, content={"detail": "index.html not found. Place frontend files in static/ directory."})

# Serve static files and media directories
app.mount("/media", StaticFiles(directory="media"), name="media")
app.mount("/static", StaticFiles(directory="static"), name="static")

if __name__ == '__main__':
    # Initialize DB tables on startup
    init_db()
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
