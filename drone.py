"""
Drone Client
Secure UAV Command & Control System
Connects to MCC and performs mutual authentication
"""

import socket
import time
import json
import struct
import sys
import argparse
import threading
from datetime import datetime
import crypto_utils

# ============================================================================
# CONFIGURATION
# ============================================================================

DRONE_ID = "DRONE_001"  # Will be set via command line
MCC_HOST = "localhost"
MCC_PORT = 5000
MIN_SECURITY_LEVEL = 2048
TIMESTAMP_TOLERANCE = 300
BUFFER_SIZE = 65536

# Opcodes (must match MCC)
OP_PARAMS = 10
OP_AUTH_REQ = 20
OP_AUTH_RESP = 30
OP_SESSION_CONF = 40
OP_SUCCESS = 50
OP_ERROR = 60
OP_GROUP_KEY = 70
OP_BROADCAST = 80
OP_SHUTDOWN = 90

# ============================================================================
# GLOBAL STATE
# ============================================================================

drone_id = None
drone_keys = None
drone_public_key = None
drone_private_key = None

# MCC public key (pre-shared)
mcc_public_key = None

# Session state
session_key = None
group_key = None
elgamal_params = None

# Socket
sock = None


# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

def log(message, level="INFO"):
    """Logging with timestamp"""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] [{level}] [{drone_id}] {message}")


def get_timestamp():
    """Get current Unix timestamp"""
    return int(time.time())


def verify_timestamp(ts, tolerance=TIMESTAMP_TOLERANCE):
    """Verify timestamp freshness"""
    current = get_timestamp()
    return abs(current - ts) <= tolerance


def send_message(sock, opcode, data):
    """Send message with opcode and length prefix"""
    try:
        data_bytes = data if isinstance(data, bytes) else data.encode('utf-8')
        length = len(data_bytes)
        
        message = struct.pack('!BI', opcode, length) + data_bytes
        sock.sendall(message)
        return True
    except Exception as e:
        log(f"Error sending message: {e}", "ERROR")
        return False


def receive_message(sock):
    """Receive message with opcode and length prefix"""
    try:
        header = sock.recv(5)
        if len(header) < 5:
            return None, None
        
        opcode, length = struct.unpack('!BI', header)
        
        data = b''
        while len(data) < length:
            chunk = sock.recv(min(length - len(data), BUFFER_SIZE))
            if not chunk:
                return None, None
            data += chunk
        
        return opcode, data
    except Exception as e:
        log(f"Error receiving message: {e}", "ERROR")
        return None, None


# ============================================================================
# PHASE 0: RECEIVE PARAMETERS
# ============================================================================

def receive_parameters(sock):
    """
    Receive and verify ElGamal parameters from MCC
    Verifies signature and parameter consistency
    """
    global elgamal_params, mcc_public_key
    
    try:
        log("Phase 0: Waiting for parameters from MCC")
        
        # Receive message
        opcode, data = receive_message(sock)
        
        if opcode != OP_PARAMS:
            log(f"Phase 0: Unexpected opcode {opcode}", "ERROR")
            return False
        
        # Parse message
        message = json.loads(data.decode('utf-8'))
        params = message['params']
        signature = (message['signature']['r'], message['signature']['s'])
        
        # Extract parameters
        p = params['p']
        g = params['g']
        sl = params['SL']
        ts0 = params['TS0']
        id_mcc = params['ID_MCC']
        
        log(f"Phase 0: Received parameters from {id_mcc}")
        log(f"  Security Level: {sl} bits")
        
        # Verify timestamp
        if not verify_timestamp(ts0):
            log("Phase 0: Stale timestamp", "ERROR")
            return False
        
        # Verify signature (need MCC public key)
        params_str = json.dumps(params, sort_keys=True)
        msg_hash = crypto_utils.sha256_hash_int(params_str)
        
        if not crypto_utils.elgamal_verify(msg_hash, signature, mcc_public_key):
            log("Phase 0: Invalid signature from MCC", "ERROR")
            log("Phase 0: SECURITY ALERT - Parameter tampering detected!", "ERROR")
            return False
        
        log("Phase 0: Signature verified")
        
        # Security checks
        # Check 1: Verify p has correct bit length
        p_bit_length = p.bit_length()
        if abs(p_bit_length - sl) > 1:  # Allow 1-bit tolerance
            log(f"Phase 0: Parameter inconsistency detected!", "ERROR")
            log(f"  Prime p has {p_bit_length} bits, but SL={sl}", "ERROR")
            log("Phase 0: SECURITY ALERT - Possible MitM attack!", "ERROR")
            return False
        
        # Check 2: Verify minimum security level
        if sl < MIN_SECURITY_LEVEL:
            log(f"Phase 0: Security level {sl} below minimum {MIN_SECURITY_LEVEL}", "ERROR")
            log("Phase 0: SECURITY ALERT - Weak parameters detected!", "ERROR")
            return False
        
        log("Phase 0: All security checks passed")
        
        # Store parameters
        elgamal_params = {
            'p': p,
            'g': g,
            'SL': sl
        }
        
        log("Phase 0: Parameters accepted")
        return True
        
    except Exception as e:
        log(f"Phase 0 error: {e}", "ERROR")
        return False


# ============================================================================
# PHASE 1A: SEND AUTHENTICATION REQUEST
# ============================================================================

def send_auth_request(sock):
    """
    Send authentication request to MCC
    Message: <TS_i || RN_i || ID_Di || C_i>
    Signed with drone's private key
    Returns session data for later phases
    """
    try:
        log("Phase 1A: Sending authentication request")
        
        # Generate random shared secret K_Di_MCC (256-bit)
        k_di_mcc = crypto_utils.bytes_to_int(crypto_utils.generate_random_bytes(32))
        
        # Generate random nonce RN_i (256-bit)
        rn_i = crypto_utils.bytes_to_int(crypto_utils.generate_random_bytes(32))
        
        # Generate timestamp
        ts_i = get_timestamp()
        
        # Encrypt K_Di_MCC with MCC's public key
        c_i = crypto_utils.elgamal_encrypt(k_di_mcc, mcc_public_key)
        
        log("Phase 1A: Generated session parameters")
        
        # Create message
        message = {
            'TS_i': ts_i,
            'RN_i': rn_i,
            'ID_Di': drone_id,
            'C_i': {
                'c1': c_i[0],
                'c2': c_i[1]
            }
        }
        
        # Sign message
        msg_str = json.dumps(message, sort_keys=True)
        msg_hash = crypto_utils.sha256_hash_int(msg_str)
        signature = crypto_utils.elgamal_sign(msg_hash, drone_private_key)
        
        # Send message with signature
        message_with_sig = {
            **message,
            'signature': {
                'r': signature[0],
                's': signature[1]
            }
        }
        
        if send_message(sock, OP_AUTH_REQ, json.dumps(message_with_sig)):
            log("Phase 1A: Authentication request sent")
            
            # Return session data for later use
            return {
                'k_di_mcc': k_di_mcc,
                'ts_i': ts_i,
                'rn_i': rn_i
            }
        else:
            log("Phase 1A: Failed to send request", "ERROR")
            return None
            
    except Exception as e:
        log(f"Phase 1A error: {e}", "ERROR")
        return None


# ============================================================================
# PHASE 1B: RECEIVE MCC RESPONSE
# ============================================================================

def receive_auth_response(sock, session_data):
    """
    Receive and verify MCC authentication response
    Verifies signature and that MCC has correct shared secret
    """
    try:
        log("Phase 1B: Waiting for MCC response")
        
        # Receive message
        opcode, data = receive_message(sock)
        
        if opcode == OP_ERROR:
            error = json.loads(data.decode('utf-8'))
            log(f"Phase 1B: MCC rejected authentication: {error}", "ERROR")
            return None
        
        if opcode != OP_AUTH_RESP:
            log(f"Phase 1B: Unexpected opcode {opcode}", "ERROR")
            return None
        
        # Parse message
        message = json.loads(data.decode('utf-8'))
        response = message['response']
        signature = (message['signature']['r'], message['signature']['s'])
        
        ts_mcc = response['TS_MCC']
        rn_mcc = response['RN_MCC']
        id_mcc = response['ID_MCC']
        c_mcc = (response['C_MCC']['c1'], response['C_MCC']['c2'])
        
        log(f"Phase 1B: Received response from {id_mcc}")
        
        # Verify timestamp
        if not verify_timestamp(ts_mcc):
            log("Phase 1B: Stale timestamp from MCC", "ERROR")
            return None
        
        # Verify signature
        response_str = json.dumps(response, sort_keys=True)
        msg_hash = crypto_utils.sha256_hash_int(response_str)
        
        if not crypto_utils.elgamal_verify(msg_hash, signature, mcc_public_key):
            log("Phase 1B: Invalid signature from MCC", "ERROR")
            return None
        
        log("Phase 1B: MCC signature verified")
        
        # Decrypt C_MCC to verify MCC has correct K_Di_MCC
        decrypted_k = crypto_utils.elgamal_decrypt(c_mcc, drone_private_key)
        
        if decrypted_k != session_data['k_di_mcc']:
            log("Phase 1B: MCC doesn't have correct shared secret!", "ERROR")
            log("Phase 1B: SECURITY ALERT - Authentication failed!", "ERROR")
            return None
        
        log("Phase 1B: MCC authenticated successfully")
        
        # Update session data
        session_data['ts_mcc'] = ts_mcc
        session_data['rn_mcc'] = rn_mcc
        
        return session_data
        
    except Exception as e:
        log(f"Phase 1B error: {e}", "ERROR")
        return None


# ============================================================================
# PHASE 2: SESSION KEY CONFIRMATION
# ============================================================================

def confirm_session(sock, session_data):
    """
    Derive session key and send confirmation to MCC
    """
    global session_key
    
    try:
        log("Phase 2: Deriving session key")
        
        # Derive session key: SK = H(K || TS_i || TS_MCC || RN_i || RN_MCC)
        k_bytes = crypto_utils.int_to_bytes(session_data['k_di_mcc'])
        ts_i_bytes = crypto_utils.int_to_bytes(session_data['ts_i'])
        ts_mcc_bytes = crypto_utils.int_to_bytes(session_data['ts_mcc'])
        rn_i_bytes = crypto_utils.int_to_bytes(session_data['rn_i'])
        rn_mcc_bytes = crypto_utils.int_to_bytes(session_data['rn_mcc'])
        
        sk_input = k_bytes + ts_i_bytes + ts_mcc_bytes + rn_i_bytes + rn_mcc_bytes
        sk = crypto_utils.sha256_hash(sk_input)
        
        log("Phase 2: Session key derived")
        
        # Generate final timestamp
        ts_final = get_timestamp()
        
        # Compute HMAC confirmation
        hmac_input = drone_id + str(ts_final)
        confirmation_hmac = crypto_utils.hmac_sha256(sk, hmac_input)
        
        # Send confirmation
        message = {
            'hmac': confirmation_hmac.hex(),
            'TS_final': ts_final
        }
        
        if not send_message(sock, OP_SESSION_CONF, json.dumps(message)):
            log("Phase 2: Failed to send confirmation", "ERROR")
            return False
        
        log("Phase 2: Confirmation sent")
        
        # Wait for MCC response
        opcode, data = receive_message(sock)
        
        if opcode == OP_ERROR:
            error = json.loads(data.decode('utf-8'))
            log(f"Phase 2: MCC rejected session: {error}", "ERROR")
            return False
        
        if opcode != OP_SUCCESS:
            log(f"Phase 2: Unexpected response {opcode}", "ERROR")
            return False
        
        # Store session key
        session_key = sk
        
        log("Phase 2: Session established successfully!")
        log("="*70)
        log(f"DRONE {drone_id} AUTHENTICATED")
        log("="*70)
        
        return True
        
    except Exception as e:
        log(f"Phase 2 error: {e}", "ERROR")
        return False


# ============================================================================
# PHASE 3: RECEIVE GROUP KEY
# ============================================================================

def receive_group_key(sock):
    """
    Receive and decrypt group key from MCC
    """
    global group_key
    
    try:
        log("Phase 3: Waiting for group key")
        
        # Receive message
        opcode, data = receive_message(sock)
        
        if opcode != OP_GROUP_KEY:
            log(f"Phase 3: Unexpected opcode {opcode}", "ERROR")
            return False
        
        # Parse message
        message = json.loads(data.decode('utf-8'))
        iv = bytes.fromhex(message['iv'])
        encrypted_gk = bytes.fromhex(message['encrypted_gk'])
        
        # Decrypt group key using session key
        gk = crypto_utils.aes_decrypt(encrypted_gk, session_key, iv)
        
        # Store group key
        group_key = gk
        
        log("Phase 3: Group key received and decrypted")
        
        # Send acknowledgment
        send_message(sock, OP_SUCCESS, json.dumps({'status': 'Group key received'}))
        
        return True
        
    except Exception as e:
        log(f"Phase 3 error: {e}", "ERROR")
        return False


# ============================================================================
# RECEIVE BROADCAST COMMANDS
# ============================================================================

def listen_for_commands(sock):
    """
    Listen for broadcast commands from MCC
    """
    global group_key
    
    log("Ready to receive commands")
    
    try:
        while True:
            opcode, data = receive_message(sock)
            
            if opcode is None:
                log("Connection closed by MCC")
                break
            
            if opcode == OP_SHUTDOWN:
                log("Shutdown signal received from MCC")
                break
            
            if opcode == OP_GROUP_KEY:
                # Handle group key update
                log("Group key update received")
                message = json.loads(data.decode('utf-8'))
                iv = bytes.fromhex(message['iv'])
                encrypted_gk = bytes.fromhex(message['encrypted_gk'])
                
                group_key = crypto_utils.aes_decrypt(encrypted_gk, session_key, iv)
                log("Group key updated")
                
                send_message(sock, OP_SUCCESS, json.dumps({'status': 'Group key updated'}))
            
            elif opcode == OP_BROADCAST:
                # Handle broadcast command
                message = json.loads(data.decode('utf-8'))
                iv = bytes.fromhex(message['iv'])
                encrypted_cmd = bytes.fromhex(message['encrypted_command'])
                received_hmac = bytes.fromhex(message['hmac'])
                
                # Verify HMAC
                expected_hmac = crypto_utils.hmac_sha256(group_key, encrypted_cmd)
                
                import hmac
                if not hmac.compare_digest(received_hmac, expected_hmac):
                    log("SECURITY ALERT: HMAC verification failed for broadcast!", "ERROR")
                    continue
                
                # Decrypt command
                command = crypto_utils.aes_decrypt(encrypted_cmd, group_key, iv)
                
                log("="*70)
                log(f"BROADCAST COMMAND RECEIVED: {command.decode('utf-8')}")
                log("="*70)
    
    except Exception as e:
        log(f"Error listening for commands: {e}", "ERROR")
    finally:
        log("Disconnecting from MCC")
        sock.close()


# ============================================================================
# MAIN CONNECTION FLOW
# ============================================================================

def connect_to_mcc():
    """
    Connect to MCC and perform authentication
    """
    global sock
    
    try:
        log(f"Connecting to MCC at {MCC_HOST}:{MCC_PORT}")
        
        # Create socket and connect
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((MCC_HOST, MCC_PORT))
        
        log("Connected to MCC")
        
        # Phase 0: Receive parameters
        if not receive_parameters(sock):
            log("Phase 0 failed", "ERROR")
            sock.close()
            return False
        
        # Phase 1A: Send authentication request
        session_data = send_auth_request(sock)
        if session_data is None:
            log("Phase 1A failed", "ERROR")
            sock.close()
            return False
        
        # Phase 1B: Receive MCC response
        session_data = receive_auth_response(sock, session_data)
        if session_data is None:
            log("Phase 1B failed", "ERROR")
            sock.close()
            return False
        
        # Phase 2: Confirm session key
        if not confirm_session(sock, session_data):
            log("Phase 2 failed", "ERROR")
            sock.close()
            return False
        
        # Authentication complete - listen for commands
        listen_for_commands(sock)
        
        return True
        
    except Exception as e:
        log(f"Connection error: {e}", "ERROR")
        if sock:
            sock.close()
        return False


# ============================================================================
# MAIN ENTRY POINT
# ============================================================================

def main():
    global drone_id, drone_keys, drone_public_key, drone_private_key, mcc_public_key
    
    # Parse command line arguments
    parser = argparse.ArgumentParser(description='Drone Client for Secure UAV C2 System')
    parser.add_argument('--id', type=str, required=True, help='Drone ID (e.g., DRONE_001)')
    parser.add_argument('--host', type=str, default='localhost', help='MCC host')
    parser.add_argument('--port', type=int, default=5000, help='MCC port')
    parser.add_argument('--mcc-pubkey', type=str, help='Path to MCC public key JSON file')
    
    args = parser.parse_args()
    
    drone_id = args.id
    MCC_HOST = args.host
    MCC_PORT = args.port
    
    print("\n" + "="*70)
    print(f"DRONE {drone_id} - INITIALIZING")
    print("="*70 + "\n")
    
    # Generate drone ElGamal keys
    log("Generating ElGamal keys (2048-bit)")
    drone_keys = crypto_utils.generate_elgamal_keys(2048)
    
    drone_public_key = {
        'p': drone_keys['p'],
        'g': drone_keys['g'],
        'y': drone_keys['y']
    }
    
    drone_private_key = {
        'p': drone_keys['p'],
        'g': drone_keys['g'],
        'x': drone_keys['x']
    }
    
    log("Drone keys generated")
    
    # Load MCC public key (in practice, this would be pre-shared)
    # For this demo, we'll need to import from MCC or use a shared file
    # For now, we'll set a placeholder - in real use, this must be pre-shared
    if args.mcc_pubkey:
        log(f"Loading MCC public key from {args.mcc_pubkey}")
        with open(args.mcc_pubkey, 'r') as f:
            mcc_public_key = json.load(f)
    else:
        log("WARNING: No MCC public key provided - will need to be set manually", "WARN")
        # For demo purposes, MCC public key should be obtained securely
        # This is a placeholder that needs to be replaced
        mcc_public_key = None
    
    # Export drone public key for MCC registration
    pubkey_file = f"{drone_id}_pubkey.json"
    with open(pubkey_file, 'w') as f:
        json.dump(drone_public_key, f, indent=2)
    log(f"Public key exported to {pubkey_file}")
    log("Share this file with MCC for registration")
    
    print("\n" + "="*70)
    print(f"DRONE {drone_id} READY")
    print("="*70 + "\n")
    
    # Connect to MCC
    if mcc_public_key:
        connect_to_mcc()
    else:
        log("Cannot connect without MCC public key", "ERROR")
        log("Please provide MCC public key via --mcc-pubkey argument", "ERROR")


if __name__ == "__main__":
    main()
