import csv
import sys
import os
import bcrypt
from datetime import datetime
from database.connection import get_db_connection, init_db

CSV_PATH = r"C:\Users\Windows 10 Pro 2026\.gemini\antigravity\brain\63490d5b-70db-4191-a3a5-c25896f97ef5\scratch\BD-Inmuebles.csv"

def hash_password(password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

def clean_agent_name(name: str) -> str:
    name = name.strip()
    if 'Jes' in name:
        return 'Jesús'
    if 'Joaq' in name:
        return 'Joaquín'
    if 'Mar' in name:
        return 'María'
    return name

def clean_username(name: str) -> str:
    # Generate clean lowercase usernames
    if name == 'Jesús':
        return 'jesus'
    if name == 'Joaquín':
        return 'joaquin'
    if name == 'María':
        return 'maria'
    return name.lower()

def parse_date(date_str: str):
    if not date_str or not date_str.strip():
        return None
    try:
        # Expected format: DD/MM/YY
        dt = datetime.strptime(date_str.strip(), '%d/%m/%y')
        return dt.strftime('%Y-%m-%d %H:%M:%S')
    except Exception as e:
        print(f"Error parsing date '{date_str}': {e}")
        return None

def migrate():
    # Make sure DB schema exists
    init_db()
    
    conn = get_db_connection()
    cursor = conn.cursor()
    
    print("Starting data migration...")
    
    # 1. Create Default Users (Admin & 6 Agents)
    users_to_create = [
        ('admin', 'Admin123!', 'admin', 'Administrador principal'),
        ('carmen', 'Cambiar123!', 'employee', 'Carmen'),
        ('jesus', 'Cambiar123!', 'employee', 'Jesús'),
        ('joaquin', 'Cambiar123!', 'employee', 'Joaquín'),
        ('luisa', 'Cambiar123!', 'employee', 'Luisa'),
        ('maria', 'Cambiar123!', 'employee', 'María'),
        ('pedro', 'Cambiar123!', 'employee', 'Pedro')
    ]
    
    user_id_map = {}
    
    for username, password, role, fullname in users_to_create:
        cursor.execute("SELECT id FROM users WHERE username = ?;", (username,))
        row = cursor.fetchone()
        if row:
            print(f"User '{username}' already exists. Mapping ID.")
            uid = row['id']
        else:
            hashed = hash_password(password)
            cursor.execute(
                "INSERT INTO users (username, password_hash, role, name, status) VALUES (?, ?, ?, ?, 'active');",
                (username, hashed, role, fullname)
            )
            uid = cursor.lastrowid
            print(f"Created user: {username} ({role})")
        user_id_map[fullname] = uid
        user_id_map[username] = uid
            
    # Map admin username to its full name just in case
    user_id_map['Administrador'] = user_id_map['admin']
    conn.commit()
    
    # 2. Create the historical client
    cursor.execute("SELECT id FROM clients WHERE document_id = '99999999';")
    row = cursor.fetchone()
    if row:
        historical_client_id = row['id']
    else:
        cursor.execute(
            "INSERT INTO clients (name, document_id, email, phone, address) VALUES (?, ?, ?, ?, ?);",
            ('Cliente Histórico', '99999999', 'historico@inmobiliaria.com', '+54 381 000 0000', 'San Miguel de Tucumán, Tucumán')
        )
        historical_client_id = cursor.lastrowid
        print("Created default historical client.")
    conn.commit()
    
    # 3. Read CSV and import
    if not os.path.exists(CSV_PATH):
        print(f"Error: CSV file not found at {CSV_PATH}")
        sys.exit(1)
        
    properties_count = 0
    sales_count = 0
    
    # Pre-check if properties are already loaded to avoid duplicates
    cursor.execute("SELECT count(*) as cnt FROM properties;")
    if cursor.fetchone()['cnt'] > 0:
        print("Properties table already populated. Skipping migration of CSV rows to avoid duplicate entries.")
        conn.close()
        return

    with open(CSV_PATH, 'r', encoding='latin1') as f:
        reader = csv.reader(f, delimiter=';')
        header = next(reader)
        
        for row in reader:
            if not row or not row[0].strip():
                continue
                
            ref = row[0].strip()
            fecha_alta_raw = row[1].strip()
            tipo = row[2].strip()
            operacion = row[3].strip()
            provincia = row[4].strip()
            superficie_raw = row[5].strip()
            precio_raw = row[6].strip()
            fecha_venta_raw = row[7].strip() if len(row) > 7 else ""
            vendedor_raw = row[8].strip() if len(row) > 8 else ""
            
            # Clean values
            code = f"PROP-{int(ref):05d}"
            fecha_alta = parse_date(fecha_alta_raw)
            superficie = int(superficie_raw) if superficie_raw else 0
            precio = float(precio_raw) if precio_raw else 0.0
            
            # Clean agent name
            agent_fullname = clean_agent_name(vendedor_raw) if vendedor_raw else 'Administrador'
            agent_user_id = user_id_map.get(agent_fullname, user_id_map['admin'])
            
            fecha_venta = parse_date(fecha_venta_raw)
            status = 'Vendido' if fecha_venta else 'Disponible'
            
            address = f"Calle Ficticia {ref}, {provincia}"
            description = f"Propiedad de tipo {tipo} disponible para {operacion} en la provincia de {provincia}. Superficie aproximada de {superficie}m2."
            owner_name = f"Propietario Histórico {ref}"
            owner_phone = "+54 381 123 4567"
            owner_email = f"propietario{ref}@inmobiliaria-test.com"
            
            # Insert property
            cursor.execute(
                """INSERT INTO properties 
                   (code, type, operation, province, address, description, area, price, status, owner_name, owner_phone, owner_email, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);""",
                (code, tipo, operacion, provincia, address, description, superficie, precio, status, owner_name, owner_phone, owner_email, fecha_alta)
            )
            property_id = cursor.lastrowid
            properties_count += 1
            
            # Insert sale if sold
            if status == 'Vendido':
                # Generate unique operation number
                date_compact = datetime.strptime(fecha_venta_raw.strip(), '%d/%m/%y').strftime('%Y%m%d')
                op_num = f"OP-{date_compact}-{int(ref):05d}"
                pdf_path = f"media/receipts/{op_num}.pdf"
                
                cursor.execute(
                    """INSERT INTO sales 
                       (operation_number, property_id, client_id, user_id, final_price, sale_date, pdf_path, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?);""",
                    (op_num, property_id, historical_client_id, agent_user_id, precio, fecha_venta, pdf_path, fecha_venta)
                )
                sales_count += 1
                
            if properties_count % 500 == 0:
                conn.commit()
                print(f"Imported {properties_count} properties...")
                
    conn.commit()
    conn.close()
    
    print("\nMigration Completed Successfully!")
    print(f"Total properties imported: {properties_count}")
    print(f"Total sales registered: {sales_count}")

if __name__ == '__main__':
    migrate()
