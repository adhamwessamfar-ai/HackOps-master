# ==============================================================================
#  HackOps Demo - Monolithic Container for Hugging Face Spaces (Free Tier)
#  Runs: MariaDB + Apache/PHP (DVWA Target) + Gradio Demo App
# ==============================================================================
FROM php:8.2-apache-bookworm

# ---------- 1. System Dependencies ----------
# Force HTTPS mirrors to bypass ISP HTTP intercepts (TE Data / WE)
RUN sed -i 's/http:/https:/g' /etc/apt/sources.list.d/debian.sources || true \
    && apt-get update --fix-missing && apt-get install -y \
    mariadb-server mariadb-client \
    libmariadb-dev \
    python3 python3-pip python3-venv \
    supervisor \
    wget unzip netcat-openbsd git \
    build-essential cmake \
    && rm -rf /var/lib/apt/lists/*

# ---------- 2. PHP Extensions (for DVWA) ----------
RUN docker-php-ext-install mysqli pdo pdo_mysql

# ---------- 3. Python Dependencies ----------
WORKDIR /app
COPY demo/requirements.txt /app/demo_requirements.txt
RUN pip3 install --no-cache-dir --break-system-packages -r /app/demo_requirements.txt

# Install llama-cpp-python for GGUF model inference on CPU
# Using CMAKE_ARGS to ensure pure CPU build (no GPU required)
RUN CMAKE_ARGS="-DGGML_BLAS=OFF" pip3 install --no-cache-dir --break-system-packages llama-cpp-python==0.3.9 || \
    pip3 install --no-cache-dir --break-system-packages llama-cpp-python==0.3.9

# ---------- 4. Setup DVWA Target ----------
WORKDIR /var/www/html
RUN rm -rf /var/www/html/*
COPY dvwa/ /var/www/html/

# ---------- 5. Setup Application Scripts ----------
WORKDIR /app
COPY templates/ /app/templates/
COPY generate_vulns.py /app/
COPY apply_vulns.php /app/
COPY requirements_docker.txt /app/requirements.txt
RUN pip3 install --no-cache-dir --break-system-packages -r /app/requirements.txt || true

# Copy DVWA pages registry (needed by generate_vulns.py)
COPY api/dvwa_pages.py /app/api/dvwa_pages.py

# ---------- 6. Copy Demo Application ----------
COPY demo/app.py /app/demo_app.py
COPY api/data/ /app/api/data/

# ---------- 7. Permissions ----------
RUN chown -R www-data:www-data /var/www/html \
    && chmod -R 755 /var/www/html \
    && mkdir -p /var/www/html/config \
    && chown -R www-data:www-data /var/www/html/config \
    && chmod 777 /var/www/html/config \
    && chmod +x /app/generate_vulns.py || true

# ---------- 8. Apache Configuration ----------
RUN echo "ServerName localhost" >> /etc/apache2/apache2.conf \
    && echo "allow_url_include=Off" >> /usr/local/etc/php/php.ini-production \
    && echo "allow_url_include=Off" >> /usr/local/etc/php/php.ini-development \
    && echo "Listen 8080" > /etc/apache2/ports.conf \
    && sed -i 's/<VirtualHost \*:80>/<VirtualHost *:8080>/' /etc/apache2/sites-available/000-default.conf

# ---------- 9. MariaDB Configuration (run without root) ----------
RUN mkdir -p /run/mysqld && chown mysql:mysql /run/mysqld \
    && mkdir -p /var/lib/mysql && chown -R mysql:mysql /var/lib/mysql

# ---------- 10. Supervisor Configuration ----------
COPY demo/supervisord.conf /etc/supervisor/conf.d/hackops.conf

# ---------- 11. Entrypoint ----------
COPY demo/entrypoint.sh /demo_entrypoint.sh
RUN chmod +x /demo_entrypoint.sh \
    && sed -i 's/\r$//' /demo_entrypoint.sh \
    && sed -i 's/\r$//' /app/generate_vulns.py || true \
    && sed -i 's/\r$//' /app/apply_vulns.php || true

# ---------- 12. Logs ----------
RUN mkdir -p /logs && chmod 777 /logs

# Hugging Face Spaces expects port 7860
EXPOSE 7860

ENTRYPOINT ["/demo_entrypoint.sh"]
