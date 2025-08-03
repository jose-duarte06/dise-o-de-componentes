
from flask import Flask, render_template, request, redirect, session, flash, url_for
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3

app = Flask(__name__)
app.secret_key = 'clave-ultrasecreta'

# Inicializar la base de datos
def init_db():
    with sqlite3.connect('taskito.db') as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS usuarios (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nombre TEXT NOT NULL,
                correo TEXT UNIQUE NOT NULL,
                contrasena TEXT NOT NULL
            );
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS tareas (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                titulo TEXT NOT NULL,
                descripcion TEXT,
                usuario_id INTEGER,
                FOREIGN KEY(usuario_id) REFERENCES usuarios(id)
            );
        """)

init_db()

@app.route('/')
def index():
    if 'usuario_id' not in session:
        return redirect(url_for('login'))
    with sqlite3.connect('taskito.db') as conn:
        tareas = conn.execute("SELECT * FROM tareas WHERE usuario_id = ?", (session['usuario_id'],)).fetchall()
    return render_template('index.html', tareas=tareas, nombre=session.get('nombre'))

@app.route('/registro', methods=['GET', 'POST'])
def registro():
    if request.method == 'POST':
        nombre = request.form['nombre']
        correo = request.form['correo']
        contrasena = request.form['contrasena']
        repetir = request.form['repetir']

        if contrasena != repetir:
            flash('Las contraseñas no coinciden.')
            return redirect(url_for('registro'))

        hash_pass = generate_password_hash(contrasena)

        try:
            with sqlite3.connect('taskito.db') as conn:
                conn.execute("INSERT INTO usuarios (nombre, correo, contrasena) VALUES (?, ?, ?)", (nombre, correo, hash_pass))
                flash('Registro exitoso. Inicia sesión.')
                return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('El correo ya está registrado.')
            return redirect(url_for('registro'))
    return render_template('registro.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        correo = request.form['correo']
        contrasena = request.form['contrasena']
        with sqlite3.connect('taskito.db') as conn:
            user = conn.execute("SELECT * FROM usuarios WHERE correo = ?", (correo,)).fetchone()
            if user and check_password_hash(user[3], contrasena):
                session['usuario_id'] = user[0]
                session['nombre'] = user[1]
                session['correo'] = user[2]
                return redirect(url_for('index'))
            else:
                flash('Credenciales incorrectas.')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/crear', methods=['POST'])
def crear():
    titulo = request.form['titulo']
    descripcion = request.form['descripcion']
    with sqlite3.connect('taskito.db') as conn:
        conn.execute("INSERT INTO tareas (titulo, descripcion, usuario_id) VALUES (?, ?, ?)",
                     (titulo, descripcion, session['usuario_id']))
    return redirect(url_for('index'))

@app.route('/eliminar/<int:id>')
def eliminar(id):
    with sqlite3.connect('taskito.db') as conn:
        conn.execute("DELETE FROM tareas WHERE id = ? AND usuario_id = ?", (id, session['usuario_id']))
    return redirect(url_for('index'))

if __name__ == '__main__':
    app.run(debug=True)
