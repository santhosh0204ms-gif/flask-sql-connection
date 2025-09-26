import psycopg2

try:
    # Connect to PostgreSQL
    conn = psycopg2.connect(
        dbname="databasemain",
        user="postgres",
        password="1234",
        host="localhost",
        port="5432"
    )
    cur = conn.cursor()

    # Create table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            name VARCHAR(100) NOT NULL,
            email VARCHAR(150) UNIQUE NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)
    conn.commit()

    # Insert sample data
    cur.execute("INSERT INTO users (name, email) VALUES (%s, %s)", ("santhosh", "santhosh@gmail.com"))
    cur.execute("INSERT INTO users (name, email) VALUES (%s, %s)", ("sam", "sam@gmail.com.com"))
    cur.execute("INSERT INTO users (name, email) VALUES (%s, %s)", ("jega", "jaga@gmail.com"))
    conn.commit()

    # Fetch data
    cur.execute("SELECT * FROM users;")
    rows = cur.fetchall()
    for row in rows:
        print(row)

    cur.close()
    conn.close()

except Exception as e:
    print("Error:", e)