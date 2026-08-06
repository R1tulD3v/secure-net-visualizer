import os

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'hardcoded-secret-key-for-demo'
    # Simulation settings
    MAX_MESSAGES_HISTORY = 50
