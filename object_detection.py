import os
import sys
import threading
import logging
import math
from datetime import datetime, timedelta
import cv2
import imutils
from ultralytics import YOLO
from twilio.rest import Client

# --- Configuration ---
MODEL_FILE     = 'weapon.pt'       # your YOLOv8 weights file
TWILIO_SID     = 'ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'
TWILIO_TOKEN   = 'your_auth_token'
TWILIO_FROM    = '+15551234567'
TWILIO_TO      = '+15557654321'
ALERT_INTERVAL = timedelta(seconds=10)
FRAME_WIDTH    = 640

# Only these YOLO class names trigger an alert
WEAPON_CLASSES = {'knife', 'pistol', 'gun', 'rifle'}

# Determine base path (handles frozen bundles)
if getattr(sys, 'frozen', False):
    BASE_DIR = sys._MEIPASS
else:
    BASE_DIR = os.path.abspath(os.path.dirname(__file__))
MODEL_PATH = os.path.join(BASE_DIR, MODEL_FILE)

# Twilio client
twilio_client = Client(TWILIO_SID, TWILIO_TOKEN)
logging.basicConfig(level=logging.INFO, format='[%(asctime)s] %(levelname)s: %(message)s')

def send_sms(body: str):
    try:
        msg = twilio_client.messages.create(to=TWILIO_TO, from_=TWILIO_FROM, body=body)
        logging.info(f"SMS sent (SID={msg.sid})")
    except Exception as e:
        logging.error(f"Twilio error: {e}")

class ObjectDetector:
    def __init__(self):
        if not os.path.exists(MODEL_PATH):
            raise FileNotFoundError(f"Model weights not found at {MODEL_PATH}")
        self.model = YOLO(MODEL_PATH)
        logging.info(f"Loaded YOLOv8 model from: {MODEL_PATH}")

        self.last_alert_time = datetime.min
        self.alert_flag = False
        self.alert_lock = threading.Lock()
        self.last_label = None  # store last weapon label

    def get_alert(self) -> bool:
        with self.alert_lock:
            return self.alert_flag

    def clear_alert(self):
        with self.alert_lock:
            self.alert_flag = False
            self.last_label = None

    def get_last_label(self):
        return self.last_label

    def gen_frames(self):
        cap = cv2.VideoCapture(0)
        if not cap.isOpened():
            logging.error("Cannot open camera")
            return
        logging.info("Camera opened for Module 2.")

        try:
            while True:
                ret, frame = cap.read()
                if not ret:
                    continue

                frame = imutils.resize(frame, width=FRAME_WIDTH)
                results = self.model(frame)[0]

                weapon_found = False
                label_for_alert = None

                # Draw detections and check for weapons
                for box in results.boxes:
                    x1, y1, x2, y2 = map(int, box.xyxy[0])
                    conf = box.conf[0].item()
                    cls  = int(box.cls[0].item())
                    label = results.names[cls]

                    # draw box
                    cv2.rectangle(frame, (x1, y1), (x2, y2), (0, 255, 0), 2)
                    cv2.putText(frame, f"{label} {conf:.2f}",
                                (x1, y1 - 10),
                                cv2.FONT_HERSHEY_SIMPLEX, 0.6, (0, 255, 0), 2)

                    # alert only on configured weapon classes above threshold
                    if label in WEAPON_CLASSES and conf > 0.5:
                        weapon_found = True
                        label_for_alert = label

                # trigger alert if weapon found and sufficient interval
                if weapon_found:
                    now = datetime.now()
                    if now - self.last_alert_time > ALERT_INTERVAL:
                        self.last_alert_time = now
                        self.last_label = label_for_alert
                        with self.alert_lock:
                            self.alert_flag = True
                        logging.info("🚨 Weapon detected – alert flag set.")
                        threading.Thread(
                            target=send_sms,
                            args=(f"🚨 {{label_for_alert.capitalize()}} detected! Authorities notified.",),
                            daemon=True
                        ).start()

                ok, jpeg = cv2.imencode('.jpg', frame)
                if not ok:
                    continue

                yield (
                    b'--frame\r\n'
                    b'Content-Type: image/jpeg\r\n\r\n' +
                    jpeg.tobytes() + b'\r\n'
                )
        finally:
            cap.release()
            logging.info("Camera released for Module 2.")

# Create a single shared detector instance
_detector        = ObjectDetector()

# Wire all module‐level functions to the *same* instance
gen_frames       = _detector.gen_frames
get_alert        = _detector.get_alert
clear_alert      = _detector.clear_alert
get_last_label   = _detector.get_last_label
