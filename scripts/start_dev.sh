#!/bin/bash

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(cd "$SCRIPT_DIR/.." && pwd)

# Start the backend
cd "$ROOT_DIR/backend"
if [ -f "venv/bin/activate" ]; then
    source venv/bin/activate
fi
python3 app/main.py &
BACKEND_PID=$!

# Start the frontend
cd "$ROOT_DIR/frontend"
npm run start &
FRONTEND_PID=$!

# Function to handle script termination
cleanup() {
    echo "Shutting down services..."
    kill $BACKEND_PID
    kill $FRONTEND_PID
    exit
}

# Set up signal handling
trap cleanup SIGINT SIGTERM

# Wait for both processes
wait