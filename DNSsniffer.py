import tkinter as tk
from tkinter import messagebox, scrolledtext
from scapy.all import sniff, DNS
import threading
import mysql.connector
from modelo import verify_url  # import model.py

capturing = False  

# ------------------ DB CONNECTION ------------------
def save_url_to_db(url):
    try:
        conn = mysql.connector.connect(
            host="localhost",
            user="root",  
            password="12345678", 
            database="dns_sniffer_db"  
        )
        cursor = conn.cursor()
        cursor.execute("INSERT INTO dns_queries (domain) VALUES (%s)", (url,))
        conn.commit()
        cursor.close()
        conn.close()
    except mysql.connector.Error as err:
        print(f"[ERROR DB] {err}")

# ------------------ PACKET CALLBACK ------------------
def packet_callback(packet):
    if packet.haslayer(DNS) and packet.haslayer('IP'):
        url = packet[DNS].qd.qname.decode()

        # Show GUI
        url_display.after(0, lambda: url_display.insert(tk.END, url + "\n"))

        # Save in DB
        save_url_to_db(url)

        # Verify if it is malicious
        if verify_url(url):
            messagebox.showwarning("¡Error!", f"URL malicious: {url}")

# ------------------ CAPTURE ------------------
def capture_urls():
    global capturing
    capturing = True
    sniff(filter="udp port 53", prn=packet_callback, store=0, stop_filter=lambda x: not capturing)

def start_capture():
    url_display.delete('1.0', tk.END)
    thread = threading.Thread(target=capture_urls)
    thread.start()

def stop_capture():
    global capturing
    capturing = False
    print("Stop capture")

# ------------------ VERIFY MANUAL ------------------
def verificar_manual():
    url = entry_url.get()
    if not url:
        messagebox.showinfo("Error", "No URL to verify.")
        return

    if verify_url(url):
        messagebox.showwarning("Malicious", f" URL '{url}' is malicious.")
    else:
        messagebox.showinfo("Safe", f"URL '{url}' is safe.")

# ------------------ GUI ------------------
window = tk.Tk()
window.title("DNS Sniffer")
window.geometry("700x500")

# TITLE
tk.Label(window, text="CAPTURE DNS", font=("Arial", 16)).pack(pady=10)

# Display URLs
url_display = scrolledtext.ScrolledText(window, height=15, width=80)
url_display.pack(pady=5)

# Bottom capture
frame_buttons = tk.Frame(window)
frame_buttons.pack(pady=10)

btn_start = tk.Button(frame_buttons, text="Start Capture", command=start_capture, bg="lightgreen", width=20)
btn_start.grid(row=0, column=0, padx=10)

btn_stop = tk.Button(frame_buttons, text="Stop Capture", command=stop_capture, bg="tomato", width=20)
btn_stop.grid(row=0, column=1, padx=10)

tk.Label(window, text="Verify URLs:", font=("Arial", 12)).pack(pady=5)
entry_url = tk.Entry(window, width=50)
entry_url.pack(pady=5)

btn_verificar = tk.Button(window, text="Verify", command=verificar_manual, bg="lightblue", width=20)
btn_verificar.pack(pady=5)

window.mainloop()
