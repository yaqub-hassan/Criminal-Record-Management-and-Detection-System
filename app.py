# app.py

import os
import sys
import threading
import webbrowser
from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, Response, jsonify, session
)
from io import StringIO
import csv
from flask import make_response, abort
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from datetime import datetime
import object_detection
from object_detection import get_last_label

# --- Handle “frozen” PyInstaller bundle paths ---
if getattr(sys, 'frozen', False):
    _MEI_PATH = sys._MEIPASS
    template_folder = os.path.join(_MEI_PATH, 'templates')
    static_folder   = os.path.join(_MEI_PATH, 'static')
else:
    base_dir        = os.path.abspath(os.path.dirname(__file__))
    template_folder = os.path.join(base_dir, 'templates')
    static_folder   = os.path.join(base_dir, 'static')

app = Flask(
    __name__,
    template_folder=template_folder,
    static_folder=static_folder
)
app.secret_key = 'your_secret_key_here'
app.config['SQLALCHEMY_DATABASE_URI'] = 'mysql+pymysql://root@localhost/security_system'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db     = SQLAlchemy(app)
bcrypt = Bcrypt(app)

# ------------------------
# Database Models
# ------------------------

class User(db.Model):
    __tablename__ = 'users'
    id            = db.Column(db.Integer, primary_key=True)
    name          = db.Column(db.String(100), nullable=False)
    email         = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    created_at    = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password):
        self.password_hash = bcrypt.generate_password_hash(password).decode('utf-8')

    def check_password(self, password):
        return bcrypt.check_password_hash(self.password_hash, password)


class CriminalRecord(db.Model):
    __tablename__ = 'criminal_records'
    id                = db.Column(db.Integer, primary_key=True)
    victim_id         = db.Column(db.String(50), nullable=False)
    victim_name       = db.Column(db.String(100), nullable=False)
    registration_date = db.Column(db.Date, nullable=False)
    date_of_birth     = db.Column(db.Date, nullable=False)
    email             = db.Column(db.String(100), nullable=False)
    phone             = db.Column(db.String(20), nullable=False)
    city              = db.Column(db.String(50), nullable=False)
    country           = db.Column(db.String(50), nullable=False)
    other_details     = db.Column(db.Text)
    created_at        = db.Column(db.DateTime, default=datetime.utcnow)


class Alert(db.Model):
    __tablename__ = 'alerts'
    id        = db.Column(db.Integer, primary_key=True)
    message   = db.Column(db.String(255), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)


# ------------------------
# Sign Up and Login
# ------------------------

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        name     = request.form['name']
        email    = request.form['email']
        password = request.form['password']

        if User.query.filter_by(email=email).first():
            flash('Email already registered.', 'warning')
        else:
            user = User(name=name, email=email)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            flash('Account created! Please log in.', 'success')
            return redirect(url_for('login'))

    return render_template('signup.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email    = request.form['email']
        password = request.form['password']
        user     = User.query.filter_by(email=email).first()

        if user and user.check_password(password):
            session['user_id'] = user.id
            flash('Logged in successfully!', 'success')
            return redirect(url_for('index'))
        else:
            flash('Invalid email or password.', 'danger')

    return render_template('login.html')


@app.route('/logout')
def logout():
    session.pop('user_id', None)
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))


@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form['email']
        user  = User.query.filter_by(email=email).first()

        if not user:
            flash('Email not found.', 'warning')
        else:
            # TODO: integrate with real email service
            flash('Password reset instructions sent to your email.', 'info')
            return redirect(url_for('login'))

    return render_template('forgot_password.html')


@app.route('/change-password', methods=['GET','POST'])
def change_password():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    user = User.query.get(session['user_id'])
    if not user:
        session.pop('user_id', None)
        flash('Session expired, please log in again.', 'warning')
        return redirect(url_for('login'))

    if request.method == 'POST':
        old     = request.form['current_password']
        new     = request.form['new_password']
        confirm = request.form['confirm_password']

        if not user.check_password(old):
            flash('Current password is incorrect.', 'danger')
        elif new != confirm:
            flash('New passwords do not match.', 'danger')
        else:
            user.set_password(new)
            db.session.commit()
            flash('Password changed successfully.', 'success')
            return redirect(url_for('change_password'))

    return render_template('change_password.html')


# ------------------------
# User Management
# ------------------------

@app.route('/users')
def manage_users():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    users = User.query.order_by(User.created_at.desc()).all()
    return render_template('users.html', users=users)


@app.route('/delete_user/<int:uid>', methods=['POST'])
def delete_user(uid):
    if 'user_id' not in session:
        return jsonify({'success': False}), 401
    if session['user_id'] == uid:
        return jsonify({'success': False, 'error': "Cannot delete yourself"}), 400

    user = User.query.get(uid)
    if not user:
        return jsonify({'success': False, 'error': "User not found"}), 404

    db.session.delete(user)
    db.session.commit()
    return jsonify({'success': True})


# ------------------------
# Main Menu
# ------------------------

@app.route('/')
def index():
    user_id = session.get('user_id')
    if not user_id:
        return redirect(url_for('login'))

    user = User.query.get(user_id)
    if not user:
        session.pop('user_id', None)
        flash('Your session has expired. Please log in again.', 'warning')
        return redirect(url_for('login'))

    return render_template('index.html', user=user)


# ------------------------
# Module 1
# ------------------------

@app.route('/module1', methods=['GET', 'POST'])
def module1():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    if request.method == 'POST':
        try:
            record = CriminalRecord(
                victim_id=request.form['victim-id'],
                victim_name=request.form['victim-name'],
                registration_date=request.form['registration-date'],
                date_of_birth=request.form['date-of-birth'],
                email=request.form['email'],
                phone=request.form['phone'],
                city=request.form['city'],
                country=request.form['country'],
                other_details=request.form.get('other-details')
            )
            db.session.add(record)
            db.session.commit()
            flash('Record saved successfully!', 'success')
        except Exception as e:
            db.session.rollback()
            flash(f'Error saving record: {e}', 'danger')
        return redirect(url_for('module1'))

    victims = CriminalRecord.query.order_by(CriminalRecord.created_at.desc()).all()
    return render_template('module1.html', victims=victims)


@app.route('/victims', methods=['GET', 'POST'])
def victims():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    search_id = request.form.get('search_id') if request.method == 'POST' else None
    if search_id:
        results = CriminalRecord.query.filter_by(victim_id=search_id).all()
    else:
        results = CriminalRecord.query.order_by(CriminalRecord.created_at.desc()).all()

    return render_template('victims.html', victims=results, search_id=search_id)


@app.route('/delete_victim/<int:vid>', methods=['POST'])
def delete_victim(vid):
    rec = CriminalRecord.query.get(vid)
    if rec:
        db.session.delete(rec)
        db.session.commit()
        return jsonify({'success': True})
    return jsonify({'success': False, 'error': 'Not found'}), 404


@app.route('/delete_all_victims', methods=['POST'])
def delete_all_victims():
    CriminalRecord.query.delete()
    db.session.commit()
    return jsonify({'success': True})


@app.route('/edit_victim/<int:vid>', methods=['GET', 'POST'])
def edit_victim(vid):
    """Load & update a single victim record."""
    victim = CriminalRecord.query.get_or_404(vid)

    if request.method == 'POST':
        # Update fields from form
        victim.victim_id         = request.form['victim-id']
        victim.victim_name       = request.form['victim-name']
        victim.registration_date = request.form['registration-date']
        victim.date_of_birth     = request.form['date-of-birth']
        victim.email             = request.form['email']
        victim.phone             = request.form['phone']
        victim.city              = request.form['city']
        victim.country           = request.form['country']
        victim.other_details     = request.form.get('other-details')
        try:
            db.session.commit()
            flash('Record updated successfully!', 'success')
            return redirect(url_for('victims'))
        except Exception as e:
            db.session.rollback()
            flash(f'Error updating record: {e}', 'danger')

    # GET: render Module 1 form with victim data
    return render_template('module1.html', victim=victim)


# ------------------------
# Module 2
# ------------------------

@app.route('/module2')
def module2():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    return render_template('module2.html')


@app.route('/video_feed')
def video_feed():
    return Response(
        object_detection.gen_frames(),
        mimetype='multipart/x-mixed-replace; boundary=frame'
    )


@app.route('/alert_status')
def alert_status():
    return jsonify({
        'alert': object_detection.get_alert(),
        'label': get_last_label() or ""
    })


@app.route('/trigger_alert', methods=['POST'])
def trigger_alert():
    data = request.get_json(silent=True) or {}
    label = data.get('label', 'Weapon')
    msg   = f"{label.capitalize()} detected!"
    new_alert = Alert(message=msg)
    db.session.add(new_alert)
    db.session.commit()
    object_detection.clear_alert()
    return jsonify({'success': True})



# ------------------------
# Module 3
# ------------------------

@app.route('/module3')
def module3():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    alerts = Alert.query.order_by(Alert.timestamp.desc()).all()
    return render_template('module3.html', alerts=alerts)


@app.route('/clear_alerts', methods=['POST'])
def clear_alerts():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    Alert.query.delete()
    db.session.commit()
    flash("All alerts cleared successfully.", "info")
    return redirect(url_for('module3'))


@app.route('/delete_alert/<int:alert_id>', methods=['POST'])
def delete_alert(alert_id):
    """Delete a single alert by ID."""
    alert = Alert.query.get(alert_id)
    if alert:
        db.session.delete(alert)
        db.session.commit()
        return jsonify({'success': True})
    return jsonify({'success': False, 'error': 'Not found'}), 404


# ------------------------
# Module 4 Reporting & Analytics
# ------------------------

@app.route('/reports', methods=['GET', 'POST'])
def reports():
    # date-range filter
    start = request.form.get('start_date')
    end   = request.form.get('end_date')
    # base queries
    rec_q   = CriminalRecord.query
    alert_q = Alert.query

    if start:
        rec_q   = rec_q.filter(CriminalRecord.created_at >= start)
        alert_q = alert_q.filter(Alert.timestamp >= start)
    if end:
        rec_q   = rec_q.filter(CriminalRecord.created_at <= end)
        alert_q = alert_q.filter(Alert.timestamp <= end)

    # totals
    total_records = rec_q.count()
    total_alerts  = alert_q.count()

    # alerts per day
    alerts_per_day = db.session.query(
        db.func.date(Alert.timestamp),
        db.func.count(Alert.id)
    ).group_by(db.func.date(Alert.timestamp))
    if start:
        alerts_per_day = alerts_per_day.filter(Alert.timestamp >= start)
    if end:
        alerts_per_day = alerts_per_day.filter(Alert.timestamp <= end)
    alerts_per_day = alerts_per_day.all()

    # recent items
    recent_records = CriminalRecord.query.order_by(
        CriminalRecord.created_at.desc()
    ).limit(5).all()
    recent_alerts = Alert.query.order_by(
        Alert.timestamp.desc()
    ).limit(5).all()

    return render_template(
        'reports.html',
        total_records=total_records,
        total_alerts=total_alerts,
        alerts_per_day=alerts_per_day,
        recent_records=recent_records,
        recent_alerts=recent_alerts,
        start=start, end=end
    )


@app.route('/export_records_csv')
def export_records_csv():
    si = StringIO()
    cw = csv.writer(si)
    cw.writerow(['ID', 'Victim ID', 'Name', 'Registered', 'DOB', 'Email', 'Phone', 'City', 'Country'])
    for r in CriminalRecord.query.order_by(CriminalRecord.id).all():
        cw.writerow([
            r.id,
            r.victim_id,
            r.victim_name,
            r.registration_date,
            r.date_of_birth,
            r.email,
            r.phone,
            r.city,
            r.country
        ])
    output = make_response(si.getvalue())
    output.headers["Content-Disposition"] = "attachment; filename=criminal_records.csv"
    output.headers["Content-Type"] = "text/csv"
    return output


@app.route('/export_alerts_csv')
def export_alerts_csv():
    si = StringIO()
    cw = csv.writer(si)
    cw.writerow(['ID', 'Message', 'Timestamp'])
    for a in Alert.query.order_by(Alert.id).all():
        cw.writerow([a.id, a.message, a.timestamp])
    output = make_response(si.getvalue())
    output.headers["Content-Disposition"] = "attachment; filename=alerts.csv"
    output.headers["Content-Type"] = "text/csv"
    return output


# ------------------------
# App Entry Point
# ------------------------

if __name__ == '__main__':
    with app.app_context():
        db.create_all()

    # Automatically open the default browser after a short delay
    url = 'http://127.0.0.1:5000'
    threading.Timer(1.0, lambda: webbrowser.open(url)).start()

    # Run without debugger or reloader
    app.run(host='0.0.0.0', port=5000, debug=False, use_reloader=False)
