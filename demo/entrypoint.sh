#!/bin/bash
set -e

echo "================================================"
echo "  HackOps Demo - Starting All Services"
echo "================================================"

# -------------------------------------------------
# 1. Initialize and Start MariaDB
# -------------------------------------------------
echo "[1/5] Initializing MariaDB..."

# Initialize database if not already done
if [ ! -d "/var/lib/mysql/mysql" ]; then
    mysql_install_db --user=mysql --datadir=/var/lib/mysql 2>/dev/null || true
fi

# Start MariaDB in the background temporarily for setup
mysqld_safe &
MYSQL_PID=$!

echo "Waiting for MariaDB to start..."
for i in $(seq 1 30); do
    if mysqladmin ping --silent 2>/dev/null; then
        echo "MariaDB is up!"
        break
    fi
    sleep 1
done

# -------------------------------------------------
# 2. Create Database and User
# -------------------------------------------------
echo "[2/5] Setting up database..."

mysql -u root <<'SETUP_SQL'
CREATE DATABASE IF NOT EXISTS dvwa;
CREATE USER IF NOT EXISTS 'dvwa'@'localhost' IDENTIFIED BY 'password';
CREATE USER IF NOT EXISTS 'dvwa'@'127.0.0.1' IDENTIFIED BY 'password';
GRANT ALL PRIVILEGES ON dvwa.* TO 'dvwa'@'localhost';
GRANT ALL PRIVILEGES ON dvwa.* TO 'dvwa'@'127.0.0.1';
ALTER USER 'root'@'localhost' IDENTIFIED BY 'password';
FLUSH PRIVILEGES;
SETUP_SQL

# -------------------------------------------------
# 3. Generate Vulnerabilities
# -------------------------------------------------
echo "[3/5] Generating random vulnerabilities..."

# Set environment variables for the target
export DB_HOST="localhost"
export DB_USER="root"
export DB_PASSWORD="password"
export DB_NAME="dvwa"

cd /app
python3 /app/generate_vulns.py 2>/dev/null || echo "Warning: Vulnerability generation had issues, continuing..."

# Sync vulns config
if [ -f /app/vulns.json ]; then
    cp /app/vulns.json /var/www/html/config/vulns.json || true
    chmod 777 /var/www/html/config/vulns.json || true
    echo "vulns.json synced successfully"
else
    echo "Warning: vulns.json not found, demo will use pre-recorded examples"
fi

# -------------------------------------------------
# 4. Apply Vulnerabilities and Seed Database
# -------------------------------------------------
echo "[4/5] Applying vulnerabilities and seeding database..."

php /app/apply_vulns.php 2>/dev/null || echo "Warning: apply_vulns had issues, continuing..."

# Seed the database tables
mysql -u root -ppassword dvwa <<'EOSQL'
DROP TABLE IF EXISTS order_items;
DROP TABLE IF EXISTS orders;
DROP TABLE IF EXISTS cart;
DROP TABLE IF EXISTS reviews;
DROP TABLE IF EXISTS products;

CREATE TABLE IF NOT EXISTS users (
    id INT PRIMARY KEY AUTO_INCREMENT,
    username VARCHAR(50) UNIQUE NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL,
    password VARCHAR(255) NOT NULL,
    role VARCHAR(20) DEFAULT 'user',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS products (
    id INT PRIMARY KEY AUTO_INCREMENT,
    name VARCHAR(100) NOT NULL,
    description TEXT,
    price DECIMAL(10,2) NOT NULL,
    stock INT DEFAULT 0,
    category VARCHAR(50),
    image_url VARCHAR(500) DEFAULT '',
    rating DECIMAL(2,1) DEFAULT 4.0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS cart (
    id INT PRIMARY KEY AUTO_INCREMENT,
    user_id INT NOT NULL,
    product_id INT NOT NULL,
    quantity INT DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (product_id) REFERENCES products(id)
);

CREATE TABLE IF NOT EXISTS orders (
    id INT PRIMARY KEY AUTO_INCREMENT,
    user_id INT NOT NULL,
    total_amount DECIMAL(10,2) NOT NULL,
    status VARCHAR(20) DEFAULT 'pending',
    shipping_address TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS order_items (
    id INT PRIMARY KEY AUTO_INCREMENT,
    order_id INT NOT NULL,
    product_id INT NOT NULL,
    price DECIMAL(10,2) NOT NULL,
    quantity INT NOT NULL,
    FOREIGN KEY (order_id) REFERENCES orders(id),
    FOREIGN KEY (product_id) REFERENCES products(id)
);

CREATE TABLE IF NOT EXISTS reviews (
    id INT PRIMARY KEY AUTO_INCREMENT,
    user_id INT NOT NULL,
    product_id INT NOT NULL,
    rating INT DEFAULT 5,
    comment TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (product_id) REFERENCES products(id)
);

INSERT IGNORE INTO users (username, email, password, role) VALUES
('admin', 'admin@secureshop.com', '5f4dcc3b5aa765d61d8327deb882cf99', 'admin'),
('john_doe', 'john@example.com', '5f4dcc3b5aa765d61d8327deb882cf99', 'user'),
('jane_smith', 'jane@example.com', '5f4dcc3b5aa765d61d8327deb882cf99', 'user');

DELETE FROM products;
INSERT INTO products (name, description, price, stock, category, image_url, rating) VALUES
('Apple MacBook Pro 16"', 'M3 Pro chip, 18GB RAM, 512GB SSD', 2499.99, 12, 'Laptops', 'https://images.unsplash.com/photo-1517336714731-489689fd1ca8?w=400', 4.8),
('Galaxy S24 Ultra', '6.8" AMOLED, 200MP, Snapdragon 8 Gen 3', 1199.99, 28, 'Phones', 'https://images.unsplash.com/photo-1610945265064-0e34e5519bbf?w=400', 4.6),
('Sony WH-1000XM5', 'Industry-leading noise cancelling', 349.99, 45, 'Audio', 'https://images.unsplash.com/photo-1618366712010-f4ae9c647dcb?w=400', 4.7),
('RTX 4090', '24GB GDDR6X, DLSS 3.0 GPU', 1599.99, 5, 'Components', 'https://images.unsplash.com/photo-1591488320449-011701bb6704?w=400', 4.9),
('LG C3 55" OLED', 'Self-lit pixels, 4K 120Hz', 1299.99, 8, 'Monitors', 'https://images.unsplash.com/photo-1593359677879-a4bb92f829d1?w=400', 4.8),
('Logitech MX Master 3S', 'Wireless ergonomic mouse', 99.99, 120, 'Accessories', 'https://images.unsplash.com/photo-1527864550417-7fd91fc51a46?w=400', 4.5);
EOSQL

echo "Database seeded successfully!"

# -------------------------------------------------
# 5. Set Permissions and Stop temp MySQL
# -------------------------------------------------
echo "[5/5] Finalizing setup..."

chown -R www-data:www-data /var/www/html
chmod -R 755 /var/www/html
chmod -R 777 /var/www/html/config

# Stop the temporary MySQL — Supervisor will start it properly
mysqladmin -u root -ppassword shutdown 2>/dev/null || true
sleep 2

echo "================================================"
echo "  HackOps Demo Environment Ready!"
echo "  Gradio UI:    http://0.0.0.0:7860"
echo "  DVWA Target:  http://127.0.0.1:8080 (internal)"
echo "================================================"

# Hand off to Supervisor to manage all services
exec /usr/bin/supervisord -c /etc/supervisor/conf.d/hackops.conf
