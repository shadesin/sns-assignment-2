"""
Mission Control Center (MCC) Server
Secure UAV Command and Control System
Handles multiple drones concurrently with ElGamal authentication
"""

import socket
import threading
import struct
import time
import sys
from typing import Dict, Optional, Tuple
import crypto_utils as crypto

# Protocol Opcodes
OPCODE_PARAM_INIT = 10
OPCODE_AUTH_REQ = 20
OPCODE_AUTH_RES = 30
OPCODE_SKCONFIRM = 40
OPCODE_SUCCESS = 50
OPCODE_ERR_MISMATCH = 60
OPCODE_GROUP_KEY = 70
OPCODE_GROUP_CMD = 80
OPCODE_SHUTDOWN = 90
OPCODE_ATTACK_MARKER = 99


class DroneSession:
    """Represents an authenticated drone session"""
    def __init__(self, drone_id: str, socket: socket.socket, session_key: bytes):
        self.drone_id = drone_id
        self.socket = socket
        self.session_key = session_key
        self.authenticated = True
        self.last_activity = time.time()


class MCCServer:
    """Mission Control Center Server"""
    
    def __init__(self, host: str = '127.0.0.1', port: int = 9000, security_level: int = 2048):
        self.host = host
        self.port = port
        self.security_level = security_level
        
        # Generate MCC's ElGamal keys
        print(f"[MCC] Generating {security_level}-bit ElGamal keys...")
        self.keys = crypto.generate_elgamal_keys(security_level)
        print(f"[MCC] Key generation complete")
        print(f"[MCC] Prime p: {self.keys.p}")
        print(f"[MCC] Generator g: {self.keys.g}")
        print(f"[MCC] Public key y: {self.keys.y}")
        
        # Fleet registry (thread-safe)
        self.drones: Dict[str, DroneSession] = {}
        self.drones_lock = threading.Lock()
        
        # Blocked drone IDs (failed authentication)
        self.blocked_ids = set()
        self.blocked_lock = threading.Lock()
        
        # Authorized drone registry (drone_id -> public key tuple)
        # In production, this would be loaded from secure configuration
        self.authorized_drones: Dict[str, Tuple[int, int, int]] = {
            "DRONE-001": None,  # Will be populated when drone sends public key
            "DRONE-002": None,
            "DRONE-003": None,
            "DRONE-004": None,
            "DRONE-005": None
        }
        self.registry_lock = threading.Lock()
        
        # MCC ID
        self.mcc_id = "MCC-001"
        
        # Server socket
        self.server_socket: Optional[socket.socket] = None
        self.running = False
        
    def start(self):
        """Start the MCC server"""
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(10)
        
        self.running = True
        print(f"[MCC] Server started on {self.host}:{self.port}")
        print(f"[MCC] Security Level: {self.security_level} bits")
        print(f"[MCC] Waiting for drone connections...")
        print(f"\n[MCC] CLI Commands: 'list', 'broadcast <cmd>', 'help', 'shutdown'\n")
        
        # Start CLI thread
        cli_thread = threading.Thread(target=self.cli_handler, daemon=True)
        cli_thread.start()
        
        # Accept connections
        try:
            while self.running:
                try:
                    self.server_socket.settimeout(1.0)
                    client_socket, address = self.server_socket.accept()
                    print(f"[MCC] New connection from {address}")
                    
                    # Handle drone in new thread
                    drone_thread = threading.Thread(
                        target=self.handle_drone,
                        args=(client_socket, address),
                        daemon=True
                    )
                    drone_thread.start()
                    
                except socket.timeout:
                    continue
                except Exception as e:
                    if self.running:
                        print(f"[MCC] Error accepting connection: {e}")
                        
        except KeyboardInterrupt:
            print("\n[MCC] Shutting down...")
        finally:
            self.shutdown()
    
    def handle_drone(self, client_socket: socket.socket, address: Tuple[str, int]):
        """Handle a single drone connection"""
        try:
            # Phase 0: Send parameters
            self.send_parameters(client_socket)
            
            # Phase 1A: Receive authentication request
            auth_data = self.receive_auth_request(client_socket)
            if auth_data is None:
                return
            
            ts_i, rn_i, drone_id, ciphertext, drone_y, signature = auth_data
            
            # Check if drone is authorized
            with self.registry_lock:
                if drone_id not in self.authorized_drones:
                    print(f"[MCC] ✗ Unauthorized drone {drone_id} attempted to connect")
                    self.send_error(client_socket, OPCODE_ERR_MISMATCH)
                    return
            
            # Use drone's public key from the auth request (ephemeral keys per session)
            drone_pubkey = (self.keys.p, self.keys.g, drone_y)
            
            # Check if drone is blocked
            with self.blocked_lock:
                if drone_id in self.blocked_ids:
                    print(f"[MCC] Blocked drone {drone_id} attempted to connect")
                    client_socket.close()
                    return
            
            # Validate timestamp freshness (prevent replay attacks)
            current_time = int(time.time() * 1000)
            time_diff = abs(current_time - ts_i)
            max_time_window = 3000  # 3 seconds (tight window to prevent replay)
            
            if time_diff > max_time_window:
                print(f"[MCC] ✓ DEFENSE: Rejecting {drone_id}: timestamp too old (diff: {time_diff}ms > {max_time_window}ms)")
                self.send_error(client_socket, OPCODE_ERR_MISMATCH)
                return
            
            print(f"[MCC] Timestamp valid for {drone_id} (diff: {time_diff}ms)")
            
            # Verify drone's signature using message format from assignment
            # SignKRDi(TSi∥RNi∥IDDi∥Ci)
            message_data = (
                struct.pack('!Q', ts_i) + rn_i + drone_id.encode() +
                crypto.serialize_elgamal_ciphertext(*ciphertext)
            )
            message_hash = crypto.sha256_hash_int(message_data)
            
            if not crypto.elgamal_verify(message_hash, signature, drone_pubkey):
                print(f"[MCC] ✗ Signature verification failed for {drone_id}")
                self.send_error(client_socket, OPCODE_ERR_MISMATCH)
                
                # Block this drone
                with self.blocked_lock:
                    self.blocked_ids.add(drone_id)
                return
            
            print(f"[MCC] ✓ Signature verified for {drone_id}")
            
            # Phase 1B: Decrypt and respond
            try:
                # Decrypt ciphertext to get K_Di,MCC
                k_di_mcc_int = crypto.elgamal_decrypt(
                    ciphertext,
                    (self.keys.p, self.keys.x)
                )
                k_di_mcc = crypto.int_to_bytes(k_di_mcc_int, 32)
                
                print(f"[MCC] Decrypted shared key from {drone_id}")
                
            except Exception as e:
                print(f"[MCC] Failed to decrypt key from {drone_id}: {e}")
                self.send_error(client_socket, OPCODE_ERR_MISMATCH)
                return
            
            # Generate response
            ts_mcc = int(time.time() * 1000)
            rn_mcc = crypto.generate_random_bytes(32)
            
            # For demo, assume we have drone's public key (in real system, use key registry)
            # For now, we'll just echo back encrypted with our own key for testing
            # In production, this would use drone's public key
            
            # Phase 2: Derive session key
            session_key = crypto.derive_session_key(k_di_mcc, ts_i, ts_mcc, rn_i, rn_mcc)
            print(f"[MCC] Derived session key for {drone_id}")
            
            # Send Phase 1B response
            self.send_auth_response(client_socket, ts_mcc, rn_mcc, k_di_mcc, drone_id, drone_y)
            
            # Phase 2: Receive and verify HMAC confirmation
            if not self.receive_session_confirmation(client_socket, drone_id, session_key):
                return
            
            # Register drone
            with self.drones_lock:
                self.drones[drone_id] = DroneSession(drone_id, client_socket, session_key)
            
            print(f"[MCC] ✓ Drone {drone_id} authenticated successfully")
            
            # Send success
            client_socket.sendall(struct.pack('!B', OPCODE_SUCCESS))
            
            # Keep connection alive and handle future messages
            self.handle_authenticated_drone(drone_id, client_socket, session_key)
            
        except Exception as e:
            print(f"[MCC] Error handling drone: {e}")
        finally:
            client_socket.close()
    
    def send_parameters(self, client_socket: socket.socket):
        """Phase 0: Send crypto parameters to drone"""
        ts_0 = int(time.time() * 1000)
        
        # Build message: M_0 = <p || g || SL || TS_0 || ID_MCC>
        p_bytes = crypto.int_to_bytes(self.keys.p)
        g_bytes = crypto.int_to_bytes(self.keys.g)
        
        message = (
            struct.pack('!I', len(p_bytes)) + p_bytes +
            struct.pack('!I', len(g_bytes)) + g_bytes +
            struct.pack('!I', self.security_level) +
            struct.pack('!Q', ts_0) +
            self.mcc_id.encode()
        )
        
        # Sign the message
        message_hash = crypto.sha256_hash_int(message)
        signature = crypto.elgamal_sign(
            message_hash,
            (self.keys.p, self.keys.g, self.keys.x)
        )
        signature_bytes = crypto.serialize_signature(*signature)
        
        # Send: OPCODE | MESSAGE | SIGNATURE_LEN | SIGNATURE | PUBLIC_KEY_Y
        y_bytes = crypto.int_to_bytes(self.keys.y)
        packet = (
            struct.pack('!B', OPCODE_PARAM_INIT) +
            struct.pack('!I', len(message)) + message +
            struct.pack('!I', len(signature_bytes)) + signature_bytes +
            struct.pack('!I', len(y_bytes)) + y_bytes
        )
        
        client_socket.sendall(packet)
        print(f"[MCC] Sent parameters to drone")
    
    def receive_auth_request(self, client_socket: socket.socket) -> Optional[Tuple]:
        """Phase 1A: Receive authentication request from drone"""
        try:
            # Receive opcode (handle client disconnect gracefully)
            data = client_socket.recv(1)
            if not data:
                print(f"[MCC] Client disconnected before sending auth request")
                return None
            opcode = struct.unpack('!B', data)[0]
            if opcode != OPCODE_AUTH_REQ:
                print(f"[MCC] Expected AUTH_REQ, got {opcode}")
                return None
            
            # Receive timestamp
            ts_i = struct.unpack('!Q', client_socket.recv(8))[0]
            
            # Receive nonce
            rn_i = client_socket.recv(32)
            
            # Receive drone ID
            drone_id_len = struct.unpack('!I', client_socket.recv(4))[0]
            drone_id = client_socket.recv(drone_id_len).decode()
            
            # Receive ciphertext
            cipher_len = struct.unpack('!I', client_socket.recv(4))[0]
            cipher_data = client_socket.recv(cipher_len)
            ciphertext = crypto.deserialize_elgamal_ciphertext(cipher_data)
            
            # Receive drone's public key (sent so MCC can verify signature)
            drone_y_len = struct.unpack('!I', client_socket.recv(4))[0]
            drone_y_bytes = client_socket.recv(drone_y_len)
            drone_y = crypto.bytes_to_int(drone_y_bytes)
            
            # Receive signature
            sig_len = struct.unpack('!I', client_socket.recv(4))[0]
            sig_data = client_socket.recv(sig_len)
            signature = crypto.deserialize_signature(sig_data)
            
            print(f"[MCC] Received auth request from {drone_id}")
            
            return (ts_i, rn_i, drone_id, ciphertext, drone_y, signature)
            
        except Exception as e:
            print(f"[MCC] Error receiving auth request: {e}")
            return None
    
    def send_auth_response(self, client_socket: socket.socket, ts_mcc: int, rn_mcc: bytes, k_di_mcc: bytes, drone_id: str, drone_y: int):
        """Phase 1B: Send authentication response"""
        try:
            # Check if drone is in authorized list
            with self.registry_lock:
                if drone_id not in self.authorized_drones:
                    print(f"[MCC] Cannot send auth response: {drone_id} not in registry")
                    return
            
            # Encrypt the key using drone's public key (correct Phase 1B)
            k_di_mcc_int = crypto.bytes_to_int(k_di_mcc)
            ciphertext = crypto.elgamal_encrypt(
                k_di_mcc_int,
                (self.keys.p, self.keys.g, drone_y)  # Use drone's public key from auth request
            )
            cipher_bytes = crypto.serialize_elgamal_ciphertext(*ciphertext)
            
            # Build message with length-prefixed MCC ID
            mcc_id_bytes = self.mcc_id.encode()
            message = (
                struct.pack('!Q', ts_mcc) +
                rn_mcc +
                struct.pack('!I', len(mcc_id_bytes)) + mcc_id_bytes +
                cipher_bytes
            )
            
            # Sign message
            message_hash = crypto.sha256_hash_int(message)
            signature = crypto.elgamal_sign(
                message_hash,
                (self.keys.p, self.keys.g, self.keys.x)
            )
            sig_bytes = crypto.serialize_signature(*signature)
            
            # Send packet
            packet = (
                struct.pack('!B', OPCODE_AUTH_RES) +
                struct.pack('!I', len(message)) + message +
                struct.pack('!I', len(sig_bytes)) + sig_bytes
            )
            
            client_socket.sendall(packet)
            print(f"[MCC] Sent auth response")
            
        except Exception as e:
            print(f"[MCC] Error sending auth response: {e}")
    
    def receive_session_confirmation(self, client_socket: socket.socket, drone_id: str, session_key: bytes) -> bool:
        """Phase 2: Receive and verify session key confirmation"""
        try:
            # Receive opcode
            opcode = struct.unpack('!B', client_socket.recv(1))[0]
            if opcode != OPCODE_SKCONFIRM:
                print(f"[MCC] Expected SKCONFIRM, got {opcode}")
                return False
            
            # Receive timestamp
            ts_final = struct.unpack('!Q', client_socket.recv(8))[0]
            
            # Receive HMAC
            hmac_tag = client_socket.recv(32)
            
            # Verify HMAC
            message_data = drone_id.encode() + struct.pack('!Q', ts_final)
            if not crypto.verify_hmac(session_key, message_data, hmac_tag):
                print(f"[MCC] HMAC verification failed for {drone_id}")
                self.send_error(client_socket, OPCODE_ERR_MISMATCH)
                
                # Block this drone
                with self.blocked_lock:
                    self.blocked_ids.add(drone_id)
                
                return False
            
            print(f"[MCC] Session key confirmed for {drone_id}")
            return True
            
        except Exception as e:
            print(f"[MCC] Error receiving session confirmation: {e}")
            return False
    
    def send_error(self, client_socket: socket.socket, error_code: int):
        """Send error message to drone"""
        try:
            client_socket.sendall(struct.pack('!B', error_code))
        except:
            pass
    
    def handle_authenticated_drone(self, drone_id: str, client_socket: socket.socket, session_key: bytes):
        """Handle messages from authenticated drone"""
        try:
            while self.running:
                client_socket.settimeout(1.0)
                try:
                    # Receive opcode
                    data = client_socket.recv(1)
                    if not data:
                        break
                    
                    opcode = struct.unpack('!B', data)[0]
                    
                    if opcode == OPCODE_GROUP_CMD:
                        # Receive encrypted command response
                        cipher_len = struct.unpack('!I', client_socket.recv(4))[0]
                        # Process command response if needed
                        pass
                    
                except socket.timeout:
                    continue
                except Exception as e:
                    break
                    
        except Exception as e:
            print(f"[MCC] Error handling authenticated drone {drone_id}: {e}")
        finally:
            # Remove from registry
            with self.drones_lock:
                if drone_id in self.drones:
                    del self.drones[drone_id]
            print(f"[MCC] Drone {drone_id} disconnected")
    
    def cli_handler(self):
        """Handle CLI commands"""
        while self.running:
            try:
                command = input().strip()
                
                if command == "list":
                    self.cmd_list()
                elif command.startswith("broadcast "):
                    cmd = command[10:]
                    self.cmd_broadcast(cmd)
                elif command == "help":
                    self.cmd_help()
                elif command == "shutdown":
                    self.running = False
                    break
                else:
                    print("[MCC] Unknown command. Type 'help' for available commands")
                    
            except EOFError:
                break
            except Exception as e:
                print(f"[MCC] CLI error: {e}")
    
    def cmd_list(self):
        """List all authenticated drones"""
        with self.drones_lock:
            if not self.drones:
                print("[MCC] No drones connected")
            else:
                print(f"\n[MCC] Connected Drones ({len(self.drones)}):")
                for drone_id, session in self.drones.items():
                    status = "✓ Authenticated" if session.authenticated else "✗ Not Authenticated"
                    print(f"  - {drone_id}: {status}")
                print()
    
    def cmd_help(self):
        """Display available commands and examples"""
        print("\n" + "="*70)
        print("MCC COMMAND CENTER - HELP")
        print("="*70)
        print("\nAvailable Commands:")
        print("  list              - Show all connected and authenticated drones")
        print("  broadcast <cmd>   - Send encrypted command to all drones")
        print("  help              - Show this help message")
        print("  shutdown          - Gracefully shutdown the MCC server")
        print("\nExample Broadcast Commands:")
        print("  broadcast PATROL_ZONE_A       - Order drones to patrol zone A")
        print("  broadcast PATROL_ZONE_B       - Order drones to patrol zone B")
        print("  broadcast RETURN_TO_BASE      - Recall all drones to base")
        print("  broadcast HOLD_POSITION       - Command drones to hold current position")
        print("  broadcast SCAN_AREA_NORTH     - Start scanning northern area")
        print("  broadcast ENGAGE_TARGET       - Engage designated target")
        print("  broadcast EMERGENCY_LANDING   - Emergency landing protocol")
        print("  broadcast STATUS_REPORT       - Request status from all drones")
        print("\nUsage Example:")
        print("  > list")
        print("  > broadcast PATROL_ZONE_A")
        print("  > shutdown")
        print("="*70 + "\n")
    
    def cmd_broadcast(self, command: str):
        """Broadcast command to all drones"""
        with self.drones_lock:
            if not self.drones:
                print("[MCC] No drones connected")
                return
            
            print(f"[MCC] Broadcasting command: {command}")
            
            # Phase 3: Generate group key
            session_keys = [session.session_key for session in self.drones.values()]
            group_key = crypto.derive_group_key(session_keys, self.keys.x)
            
            print(f"[MCC] Generated group key")
            
            # Send group key to each drone
            for drone_id, session in self.drones.items():
                try:
                    # Encrypt group key with drone's session key
                    gk_encrypted, iv = crypto.aes_encrypt_cbc(session.session_key, group_key)
                    
                    packet = (
                        struct.pack('!B', OPCODE_GROUP_KEY) +
                        struct.pack('!I', len(gk_encrypted)) + gk_encrypted +
                        iv
                    )
                    
                    session.socket.sendall(packet)
                    print(f"[MCC] Sent group key to {drone_id}")
                    
                except Exception as e:
                    print(f"[MCC] Failed to send group key to {drone_id}: {e}")
            
            # Send encrypted command
            time.sleep(0.5)  # Wait for drones to receive group key
            
            for drone_id, session in self.drones.items():
                try:
                    # Encrypt command with group key
                    cmd_encrypted, iv = crypto.aes_encrypt_cbc(group_key, command.encode())
                    
                    # Compute HMAC
                    hmac_tag = crypto.compute_hmac(group_key, cmd_encrypted)
                    
                    packet = (
                        struct.pack('!B', OPCODE_GROUP_CMD) +
                        struct.pack('!I', len(cmd_encrypted)) + cmd_encrypted +
                        iv +
                        hmac_tag
                    )
                    
                    session.socket.sendall(packet)
                    print(f"[MCC] Sent command to {drone_id}")
                    
                except Exception as e:
                    print(f"[MCC] Failed to send command to {drone_id}: {e}")
            
            print(f"[MCC] Broadcast complete\n")
    
    def shutdown(self):
        """Shutdown the server"""
        self.running = False
        
        # Close all drone connections
        with self.drones_lock:
            for drone_id, session in self.drones.items():
                try:
                    session.socket.sendall(struct.pack('!B', OPCODE_SHUTDOWN))
                    session.socket.close()
                except:
                    pass
            self.drones.clear()
        
        # Close server socket
        if self.server_socket:
            try:
                self.server_socket.close()
            except:
                pass
        
        print("[MCC] Server stopped")


def main():
    """Main entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(description='MCC Server')
    parser.add_argument('--host', default='127.0.0.1', help='Host address')
    parser.add_argument('--port', type=int, default=9000, help='Port number')
    parser.add_argument('--security-level', type=int, default=2048, 
                       help='Security level in bits (2048 or 3072)')
    
    args = parser.parse_args()
    
    server = MCCServer(args.host, args.port, args.security_level)
    server.start()


if __name__ == '__main__':
    main()
