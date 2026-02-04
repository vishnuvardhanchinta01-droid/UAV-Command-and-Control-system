"""
Mission Control Center (MCC) Server
Secure UAV Command & Control System
Handles multiple concurrent drone connections with mutual authentication
"""

import socket
import threading
import time
import json
import struct
import sys
from datetime import datetime
import crypto_utils

# ============================================================================
# CONFIGURATION
# ============================================================================

MCC_ID = "MCC_001"
MCC_PORT = 5000
SECURITY_LEVEL = 2048
TIMESTAMP_TOLERANCE = 300  # 5 minutes in seconds
BUFFER_SIZE = 65536

# Opcodes
OP_PARAMS = 10          # Phase 0: Parameter distribution
OP_AUTH_REQ = 20        # Phase 1A: Drone authentication request
OP_AUTH_RESP = 30       # Phase 1B: MCC authentication response
OP_SESSION_CONF = 40    # Phase 2: Session key confirmation
OP_SUCCESS = 50         # Authentication success
OP_ERROR = 60           # Authentication error
OP_GROUP_KEY = 70       # Phase 3: Group key distribution
OP_BROADCAST = 80       # Broadcast command
OP_SHUTDOWN = 90        # Shutdown signal

# ============================================================================
# GLOBAL STATE
# ============================================================================

# MCC ElGamal keys (generated at startup)
mcc_keys = None
mcc_public_key = None
mcc_private_key = None

# ElGamal parameters (p, g, SL)
elgamal_params = None

# Fleet registry: {drone_id: drone_info}
fleet_registry = {}
registry_lock = threading.Lock()

# Drone public keys (pre-shared) - in practice, loaded from secure storage
drone_public_keys = {}

# Group key
group_key = None
group_key_lock = threading.Lock()

# Nonce cache for replay protection
used_nonces = set()
nonce_lock = threading.Lock()


# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

def log(message, level="INFO"):
    """Thread-safe logging with timestamp"""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    thread_name = threading.current_thread().name
    print(f"[{timestamp}] [{level}] [{thread_name}] {message}")


def get_timestamp():
    """Get current Unix timestamp"""
    return int(time.time())


def verify_timestamp(ts, tolerance=TIMESTAMP_TOLERANCE):
    """Verify timestamp freshness"""
    current = get_timestamp()
    return abs(current - ts) <= tolerance


def send_message(sock, opcode, data):
    """
    Send message with opcode and length prefix
    Format: [opcode:1][length:4][data:length]
    """
    try:
        data_bytes = data if isinstance(data, bytes) else data.encode('utf-8')
        length = len(data_bytes)
        
        # Pack: opcode (1 byte) + length (4 bytes) + data
        message = struct.pack('!BI', opcode, length) + data_bytes
        sock.sendall(message)
        return True
    except Exception as e:
        log(f"Error sending message: {e}", "ERROR")
        return False


def receive_message(sock):
    """
    Receive message with opcode and length prefix
    Returns: (opcode, data)
    """
    try:
        # Receive opcode and length (5 bytes)
        header = sock.recv(5)
        if len(header) < 5:
            return None, None
        
        opcode, length = struct.unpack('!BI', header)
        
        # Receive data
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


def add_drone_public_key(drone_id, public_key):
    """Register drone public key (simulates pre-shared keys)"""
    drone_public_keys[drone_id] = public_key
    log(f"Registered public key for {drone_id}")


# ============================================================================
# PHASE 0: PARAMETER INITIALIZATION
# ============================================================================

def send_parameters(sock):
    """
    Send ElGamal parameters to drone
    Message: <p || g || SL || TS0 || ID_MCC>
    Signed with MCC private key
    """
    try:
        log("Phase 0: Sending parameters to drone")
        
        # Create parameter message
        ts0 = get_timestamp()
        params = elgamal_params.copy()
        params['TS0'] = ts0
        params['ID_MCC'] = MCC_ID
        
        # Serialize parameters
        params_str = json.dumps(params, sort_keys=True)
        
        # Sign parameters
        msg_hash = crypto_utils.sha256_hash_int(params_str)
        signature = crypto_utils.elgamal_sign(msg_hash, mcc_private_key)
        
        # Create message with signature
        message = {
            'params': params,
            'signature': {
                'r': signature[0],
                's': signature[1]
            }
        }
        
        # Send message
        message_json = json.dumps(message)
        if send_message(sock, OP_PARAMS, message_json):
            log("Phase 0: Parameters sent successfully")
            return True
        else:
            log("Phase 0: Failed to send parameters", "ERROR")
            return False
            
    except Exception as e:
        log(f"Phase 0 error: {e}", "ERROR")
        return False


# ============================================================================
# PHASE 1B: MCC AUTHENTICATION RESPONSE
# ============================================================================

def handle_auth_request(sock, opcode, data):
    """
    Handle drone authentication request
    Receive: <TS_i || RN_i || ID_Di || C_i || Signature>
    Respond: <TS_MCC || RN_MCC || ID_MCC || C_MCC || Signature>
    """
    try:
        log("Phase 1B: Processing authentication request")
        
        # Parse message
        message = json.loads(data.decode('utf-8'))
        
        ts_i = message['TS_i']
        rn_i = message['RN_i']
        drone_id = message['ID_Di']
        c_i = (message['C_i']['c1'], message['C_i']['c2'])
        signature = (message['signature']['r'], message['signature']['s'])
        
        log(f"Phase 1B: Authentication request from {drone_id}")
        
        # Verify timestamp freshness
        if not verify_timestamp(ts_i):
            log(f"Phase 1B: Stale timestamp from {drone_id}", "ERROR")
            send_message(sock, OP_ERROR, json.dumps({'error': 'Stale timestamp'}))
            return None
        
        # Check for nonce reuse (replay protection)
        with nonce_lock:
            if rn_i in used_nonces:
                log(f"Phase 1B: Nonce reuse detected from {drone_id}", "ERROR")
                send_message(sock, OP_ERROR, json.dumps({'error': 'Nonce reuse'}))
                return None
            used_nonces.add(rn_i)
        
        # Get drone's public key
        if drone_id not in drone_public_keys:
            log(f"Phase 1B: Unknown drone {drone_id}", "ERROR")
            send_message(sock, OP_ERROR, json.dumps({'error': 'Unknown drone'}))
            return None
        
        drone_pub_key = drone_public_keys[drone_id]
        
        # Verify signature
        msg_for_sig = json.dumps({
            'TS_i': ts_i,
            'RN_i': rn_i,
            'ID_Di': drone_id,
            'C_i': message['C_i']
        }, sort_keys=True)
        
        msg_hash = crypto_utils.sha256_hash_int(msg_for_sig)
        
        if not crypto_utils.elgamal_verify(msg_hash, signature, drone_pub_key):
            log(f"Phase 1B: Invalid signature from {drone_id}", "ERROR")
            send_message(sock, OP_ERROR, json.dumps({'error': 'Invalid signature'}))
            return None
        
        log(f"Phase 1B: Signature verified for {drone_id}")
        
        # Decrypt C_i to get K_Di_MCC
        k_di_mcc = crypto_utils.elgamal_decrypt(c_i, mcc_private_key)
        log(f"Phase 1B: Decrypted shared secret from {drone_id}")
        
        # Generate MCC nonce and timestamp
        rn_mcc = crypto_utils.bytes_to_int(crypto_utils.generate_random_bytes(32))
        ts_mcc = get_timestamp()
        
        # Encrypt K_Di_MCC with drone's public key
        c_mcc = crypto_utils.elgamal_encrypt(k_di_mcc, drone_pub_key)
        
        # Create response message
        response = {
            'TS_MCC': ts_mcc,
            'RN_MCC': rn_mcc,
            'ID_MCC': MCC_ID,
            'C_MCC': {
                'c1': c_mcc[0],
                'c2': c_mcc[1]
            }
        }
        
        # Sign response
        response_str = json.dumps(response, sort_keys=True)
        msg_hash = crypto_utils.sha256_hash_int(response_str)
        signature = crypto_utils.elgamal_sign(msg_hash, mcc_private_key)
        
        # Send response
        response_with_sig = {
            'response': response,
            'signature': {
                'r': signature[0],
                's': signature[1]
            }
        }
        
        if send_message(sock, OP_AUTH_RESP, json.dumps(response_with_sig)):
            log(f"Phase 1B: Response sent to {drone_id}")
            
            # Return session data for Phase 2
            return {
                'drone_id': drone_id,
                'k_di_mcc': k_di_mcc,
                'ts_i': ts_i,
                'ts_mcc': ts_mcc,
                'rn_i': rn_i,
                'rn_mcc': rn_mcc,
                'drone_pub_key': drone_pub_key
            }
        else:
            log(f"Phase 1B: Failed to send response to {drone_id}", "ERROR")
            return None
            
    except Exception as e:
        log(f"Phase 1B error: {e}", "ERROR")
        return None


# ============================================================================
# PHASE 2: SESSION KEY CONFIRMATION
# ============================================================================

def confirm_session_key(sock, session_data):
    """
    Confirm session key with drone
    Derive SK and verify HMAC
    """
    try:
        log(f"Phase 2: Confirming session key for {session_data['drone_id']}")
        
        # Derive session key: SK = H(K || TS_i || TS_MCC || RN_i || RN_MCC)
        k_bytes = crypto_utils.int_to_bytes(session_data['k_di_mcc'])
        ts_i_bytes = crypto_utils.int_to_bytes(session_data['ts_i'])
        ts_mcc_bytes = crypto_utils.int_to_bytes(session_data['ts_mcc'])
        rn_i_bytes = crypto_utils.int_to_bytes(session_data['rn_i'])
        rn_mcc_bytes = crypto_utils.int_to_bytes(session_data['rn_mcc'])
        
        sk_input = k_bytes + ts_i_bytes + ts_mcc_bytes + rn_i_bytes + rn_mcc_bytes
        sk = crypto_utils.sha256_hash(sk_input)
        
        log(f"Phase 2: Derived session key for {session_data['drone_id']}")
        
        # Receive confirmation message
        opcode, data = receive_message(sock)
        
        if opcode != OP_SESSION_CONF:
            log(f"Phase 2: Unexpected opcode {opcode}", "ERROR")
            return False
        
        # Parse confirmation
        message = json.loads(data.decode('utf-8'))
        received_hmac = bytes.fromhex(message['hmac'])
        ts_final = message['TS_final']
        
        # Verify timestamp
        if not verify_timestamp(ts_final):
            log(f"Phase 2: Stale final timestamp from {session_data['drone_id']}", "ERROR")
            send_message(sock, OP_ERROR, json.dumps({'error': 'Stale timestamp'}))
            return False
        
        # Compute expected HMAC
        hmac_input = session_data['drone_id'] + str(ts_final)
        expected_hmac = crypto_utils.hmac_sha256(sk, hmac_input)
        
        # Constant-time comparison
        import hmac as hmac_module
        if not hmac_module.compare_digest(received_hmac, expected_hmac):
            log(f"Phase 2: HMAC verification failed for {session_data['drone_id']}", "ERROR")
            send_message(sock, OP_ERROR, json.dumps({'error': 'HMAC mismatch'}))
            return False
        
        log(f"Phase 2: HMAC verified for {session_data['drone_id']}")
        
        # Add drone to fleet registry
        with registry_lock:
            fleet_registry[session_data['drone_id']] = {
                'socket': sock,
                'session_key': sk,
                'status': 'authenticated',
                'timestamp': get_timestamp(),
                'public_key': session_data['drone_pub_key']
            }
        
        log(f"Phase 2: {session_data['drone_id']} added to fleet")
        
        # Send success
        send_message(sock, OP_SUCCESS, json.dumps({'status': 'Authenticated'}))
        
        return True
        
    except Exception as e:
        log(f"Phase 2 error: {e}", "ERROR")
        return False


# ============================================================================
# DRONE CONNECTION HANDLER
# ============================================================================

def handle_drone(client_socket, client_address):
    """
    Handle individual drone connection
    Executes Phases 0, 1B, 2
    """
    log(f"New connection from {client_address}")
    
    try:
        # Phase 0: Send parameters
        if not send_parameters(client_socket):
            log("Failed to send parameters", "ERROR")
            client_socket.close()
            return
        
        # Phase 1A: Receive authentication request
        opcode, data = receive_message(client_socket)
        
        if opcode != OP_AUTH_REQ:
            log(f"Unexpected opcode in Phase 1A: {opcode}", "ERROR")
            client_socket.close()
            return
        
        # Phase 1B: Process authentication and send response
        session_data = handle_auth_request(client_socket, opcode, data)
        
        if session_data is None:
            log("Authentication request failed", "ERROR")
            client_socket.close()
            return
        
        # Phase 2: Confirm session key
        if not confirm_session_key(client_socket, session_data):
            log("Session key confirmation failed", "ERROR")
            client_socket.close()
            return
        
        log(f"{session_data['drone_id']} authenticated successfully!")
        
        # Keep connection alive for commands
        while True:
            opcode, data = receive_message(client_socket)
            
            if opcode is None:
                log(f"{session_data['drone_id']} disconnected")
                break
            
            # Handle other messages (acknowledgments, etc.)
            if opcode == OP_SUCCESS:
                log(f"Acknowledgment received from {session_data['drone_id']}")
            
    except Exception as e:
        log(f"Error handling drone: {e}", "ERROR")
    finally:
        # Remove from registry
        if 'session_data' in locals() and session_data:
            with registry_lock:
                if session_data['drone_id'] in fleet_registry:
                    del fleet_registry[session_data['drone_id']]
                    log(f"{session_data['drone_id']} removed from fleet")
        
        client_socket.close()


# ============================================================================
# PHASE 3: GROUP KEY DISTRIBUTION & BROADCASTING
# ============================================================================

def distribute_group_key():
    """
    Compute and distribute group key to all authenticated drones
    GK = H(SK_D1 || SK_D2 || ... || SK_Dn || KR_MCC)
    """
    global group_key
    
    try:
        log("Phase 3: Distributing group key")
        
        with registry_lock:
            if not fleet_registry:
                log("No drones in fleet", "ERROR")
                return False
            
            # Aggregate all session keys
            sk_aggregate = b''
            drones = list(fleet_registry.items())
            
            for drone_id, info in drones:
                sk_aggregate += info['session_key']
            
            # Add MCC private key for freshness
            kr_mcc_bytes = crypto_utils.int_to_bytes(mcc_private_key['x'])
            sk_aggregate += kr_mcc_bytes
            
            # Compute group key
            gk = crypto_utils.sha256_hash(sk_aggregate)
            
            with group_key_lock:
                group_key = gk
            
            log(f"Phase 3: Group key computed")
            
            # Distribute to each drone
            for drone_id, info in drones:
                try:
                    # Encrypt GK with drone's session key
                    iv, encrypted_gk = crypto_utils.aes_encrypt(gk, info['session_key'])
                    
                    # Send encrypted group key
                    message = {
                        'iv': iv.hex(),
                        'encrypted_gk': encrypted_gk.hex()
                    }
                    
                    send_message(info['socket'], OP_GROUP_KEY, json.dumps(message))
                    log(f"Phase 3: Group key sent to {drone_id}")
                    
                except Exception as e:
                    log(f"Phase 3: Failed to send group key to {drone_id}: {e}", "ERROR")
        
        return True
        
    except Exception as e:
        log(f"Phase 3 error: {e}", "ERROR")
        return False


def broadcast_command(command):
    """
    Broadcast encrypted command to all drones
    """
    try:
        log(f"Broadcasting command: {command}")
        
        # First ensure group key is distributed
        if group_key is None:
            if not distribute_group_key():
                log("Failed to distribute group key", "ERROR")
                return False
        
        with group_key_lock:
            gk = group_key
        
        # Encrypt command with group key
        iv, encrypted_cmd = crypto_utils.aes_encrypt(command.encode('utf-8'), gk)
        
        # Compute HMAC
        cmd_hmac = crypto_utils.hmac_sha256(gk, encrypted_cmd)
        
        # Prepare broadcast message
        message = {
            'iv': iv.hex(),
            'encrypted_command': encrypted_cmd.hex(),
            'hmac': cmd_hmac.hex()
        }
        
        message_json = json.dumps(message)
        
        # Send to all drones
        with registry_lock:
            for drone_id, info in fleet_registry.items():
                try:
                    send_message(info['socket'], OP_BROADCAST, message_json)
                    log(f"Command sent to {drone_id}")
                except Exception as e:
                    log(f"Failed to send command to {drone_id}: {e}", "ERROR")
        
        log("Broadcast complete")
        return True
        
    except Exception as e:
        log(f"Broadcast error: {e}", "ERROR")
        return False


# ============================================================================
# CLI INTERFACE
# ============================================================================

def cli_interface():
    """Command-line interface for MCC control"""
    print("\n" + "="*70)
    print("MCC COMMAND & CONTROL INTERFACE")
    print("="*70)
    print("\nCommands:")
    print("  list                  - Show all authenticated drones")
    print("  broadcast <command>   - Send command to all drones")
    print("  shutdown              - Shutdown server")
    print("="*70 + "\n")
    
    while True:
        try:
            cmd = input("MCC> ").strip()
            
            if not cmd:
                continue
            
            if cmd == "list":
                with registry_lock:
                    if not fleet_registry:
                        print("No drones in fleet")
                    else:
                        print(f"\nAuthenticated Drones: {len(fleet_registry)}")
                        print("-" * 70)
                        print(f"{'Drone ID':<20} {'Status':<15} {'Timestamp':<20}")
                        print("-" * 70)
                        for drone_id, info in fleet_registry.items():
                            ts = datetime.fromtimestamp(info['timestamp']).strftime('%Y-%m-%d %H:%M:%S')
                            print(f"{drone_id:<20} {info['status']:<15} {ts:<20}")
                        print("-" * 70 + "\n")
            
            elif cmd.startswith("broadcast "):
                command = cmd[10:].strip()
                if command:
                    broadcast_command(command)
                else:
                    print("Error: No command specified")
            
            elif cmd == "shutdown":
                print("Shutting down MCC...")
                
                # Send shutdown to all drones
                with registry_lock:
                    for drone_id, info in fleet_registry.items():
                        try:
                            send_message(info['socket'], OP_SHUTDOWN, json.dumps({'msg': 'Shutdown'}))
                        except:
                            pass
                
                print("Goodbye!")
                sys.exit(0)
            
            else:
                print(f"Unknown command: {cmd}")
        
        except KeyboardInterrupt:
            print("\nUse 'shutdown' command to exit")
        except Exception as e:
            print(f"Error: {e}")


# ============================================================================
# SERVER MAIN LOOP
# ============================================================================

def start_server():
    """Start MCC server and listen for drone connections"""
    global mcc_keys, mcc_public_key, mcc_private_key, elgamal_params
    
    print("\n" + "="*70)
    print("MISSION CONTROL CENTER (MCC) - INITIALIZING")
    print("="*70 + "\n")
    
    # Generate MCC ElGamal keys
    log(f"Generating MCC ElGamal keys (Security Level: {SECURITY_LEVEL} bits)")
    mcc_keys = crypto_utils.generate_elgamal_keys(SECURITY_LEVEL)
    
    mcc_public_key = {
        'p': mcc_keys['p'],
        'g': mcc_keys['g'],
        'y': mcc_keys['y']
    }
    
    mcc_private_key = {
        'p': mcc_keys['p'],
        'g': mcc_keys['g'],
        'x': mcc_keys['x']
    }
    
    # Store parameters for distribution
    elgamal_params = {
        'p': mcc_keys['p'],
        'g': mcc_keys['g'],
        'SL': SECURITY_LEVEL
    }
    
    log("MCC keys generated successfully")
    log(f"MCC ID: {MCC_ID}")
    log(f"Listening on port: {MCC_PORT}")
    
    # Create server socket
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind(('0.0.0.0', MCC_PORT))
    server_socket.listen(5)
    
    log("MCC server started successfully")
    print("\n" + "="*70)
    print("MCC READY - WAITING FOR DRONE CONNECTIONS")
    print("="*70 + "\n")
    
    # Start CLI interface in separate thread
    cli_thread = threading.Thread(target=cli_interface, daemon=True)
    cli_thread.start()
    
    # Main server loop
    try:
        while True:
            client_socket, client_address = server_socket.accept()
            
            # Handle each drone in separate thread
            drone_thread = threading.Thread(
                target=handle_drone,
                args=(client_socket, client_address),
                daemon=True
            )
            drone_thread.start()
    
    except KeyboardInterrupt:
        log("Server interrupted")
    finally:
        server_socket.close()
        log("Server shutdown")


# ============================================================================
# MAIN ENTRY POINT
# ============================================================================

if __name__ == "__main__":
    start_server()
