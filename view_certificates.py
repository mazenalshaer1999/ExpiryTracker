import sqlite3

# Connect to database
connection = sqlite3.connect("certificates.db")
cursor = connection.cursor()

# Retrieve all certificates
cursor.execute("SELECT * FROM certificates")

certificates = cursor.fetchall()

# Display certificates
for certificate in certificates:
    print("-------------------------")
    print("ID:", certificate[0])
    print("Subject:", certificate[1])
    print("Issuer:", certificate[2])
    print("Serial Number:", certificate[3])
    print("Expiry Date:", certificate[4])
    print("Days Remaining:", certificate[5])
    print("Status:", certificate[6])

connection.close()