#!/bin/bash
cd "$(dirname "$0")/.." || exit 1

TEST_ENV="Test-Environment"
MW="MiddleWare-Interception"

echo "====================================================="
echo "   Security Middleware Test Environment Setup"
echo "====================================================="
echo

for cmd in java mvn node mariadb; do
    command -v $cmd >/dev/null 2>&1 || { echo "$cmd is required but not installed. Aborting."; exit 1; }
done

echo "✓ Required programs found"
echo

mkdir -p "$TEST_ENV/logs"

if [ ! -d "$TEST_ENV/node_modules" ]; then
    echo "Installing Node.js dependencies..."
    cd "$TEST_ENV" || exit 1
    npm install express body-parser
    cd ..
    echo "✓ Node.js dependencies installed"
fi

echo "Building Java middleware..."
cd "$MW" || exit 1

mvn clean package
if [ $? -eq 0 ]; then
    echo "✓ Java dependencies installed and project built"
else
    echo "✗ Maven build failed"
    exit 1
fi
cd ..

echo "Setting up MariaDB database..."
# Credentials live in a git-ignored .env file (template: .env.example).
if [ ! -f .env ]; then
    read -r -p "Enter MariaDB username: " DB_USERNAME
    read -r -s -p "Enter MariaDB password: " DB_PASSWORD
    echo
    # %q shell-escapes values so passwords containing $, spaces or quotes survive
    (umask 077; printf 'DB_USERNAME=%q\nDB_PASSWORD=%q\n' "$DB_USERNAME" "$DB_PASSWORD" > .env)
    echo "✓ Saved credentials to .env (git-ignored)"
fi
set -a
. ./.env
set +a

if MYSQL_PWD="$DB_PASSWORD" mariadb -u "$DB_USERNAME" < "$MW/sql/setup_db.sql"; then
    echo "✓ Database setup complete"
else
    echo "✗ Database setup failed — run $MW/sql/setup_db.sql manually if needed"
fi
echo

# Start services
echo "Starting services..."
cd "$TEST_ENV" || exit 1

node app.js > logs/real-backend.log 2>&1 &
REAL_PID=$!
echo "✓ Real backend server (PID: $REAL_PID)"

node honeypot.js > logs/honeypot.log 2>&1 &
HONEYPOT_PID=$!
echo "✓ Honeypot server (PID: $HONEYPOT_PID)"

cd ..
java -jar "$MW/target/security-middleware-1.0.0.jar" "$MW/config.properties" > "$TEST_ENV/logs/middleware.log" 2>&1 &
MIDDLEWARE_PID=$!
echo "✓ Security middleware (PID: $MIDDLEWARE_PID)"

echo -e "$REAL_PID\n$HONEYPOT_PID\n$MIDDLEWARE_PID" > "$TEST_ENV/logs/pids.txt"

echo
echo "====================================================="
echo "All services started:"
echo "  Middleware (send traffic here): http://localhost:8080"
echo "  Real backend:                   http://localhost:3001"
echo "  Honeypot:                       http://localhost:3002"
echo "Dashboard: cd $MW/python_interface && python app.py  (http://localhost:5000)"
echo "To stop all services, run: ./ControlScripts/stop.sh"
echo "====================================================="
