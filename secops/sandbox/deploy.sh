#!/bin/bash
set -e

echo "Installing Node.js dependencies..."
npm ci --omit=dev

echo "Deployment complete. App ready to start."
