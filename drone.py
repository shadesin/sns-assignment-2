"""
Drone Client
Secure UAV Command and Control System
Authenticates with MCC and receives commands
"""

import socket
import struct
import time
import sys
from typing import Optional, Tuple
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


class Drone:
    """Drone client"""
    
    def __init__(self, drone_id: str, mcc_host: str = '127.0.0.1', mcc_port: int = 9000,
                 min_security_level: int = 2048):
        self.drone_id = drone_id
        self.mcc_host = mcc_host
        self.mcc_port = mcc_port
        self.min_security_level = min_security_level
        
        # MCC parameters (received in Phase 0)
        self.mcc_p: Optional[int] = None
        self.mcc_g: Optional[int] = None
        self.mcc_y: Optional[int] = None
        self.mcc_sl: Optional[int] = None
        self.mcc_id: Optional[str] = None
        
        # Drone's ElGamal keys (generated after receiving MCC parameters)
        self.keys: Optional[crypto.ElGamalKeys] = None
        
        # Session data
        self.shared_key: Optional[bytes] = None
        self.session_key: Optional[bytes] = None
        self.group_key: Optional[bytes] = None
        
        # Socket
        self.socket: Optional[socket.socket] = None
        
        # Authentication state
        self.authenticated = False
    
    def connect(self) -> bool:
        """Connect to MCC and authenticate"""
        try:
            # Create socket
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.connect((self.mcc_host, self.mcc_port))
            print(f"[{self.drone_id}] Connected to MCC at {self.mcc_host}:{self.mcc_port}")
            
            # Phase 0: Receive parameters
            if not self.receive_parameters():
                return False
            
            # Phase 1A: Send authentication request
            if not self.send_auth_request():
                return False
            
            # Phase 1B: Receive authentication response
            if not self.receive_auth_response():
                return False
            
            # Phase 2: Send session key confirmation
            if not self.send_session_confirmation():
                return False
            
            # Wait for success
            if not self.receive_success():
                return False
            
            self.authenticated = True
            print(f"[{self.drone_id}] ✓ Authentication successful!")
            
            return True
            
        except Exception as e:
            print(f"[{self.drone_id}] Connection error: {e}")
            return False
    
    def receive_parameters(self) -> bool:
        """Phase 0: Receive and verify crypto parameters"""
        try:
            # Receive opcode
            opcode = struct.unpack('!B', self.socket.recv(1))[0]
            if opcode != OPCODE_PARAM_INIT:
                print(f"[{self.drone_id}] Expected PARAM_INIT, got {opcode}")
                return False
            
            # Receive message length
            msg_len = struct.unpack('!I', self.socket.recv(4))[0]
            message = self.socket.recv(msg_len)
            
            # Receive signature
            sig_len = struct.unpack('!I', self.socket.recv(4))[0]
            sig_data = self.socket.recv(sig_len)
            signature = crypto.deserialize_signature(sig_data)
            
            # Receive MCC public key
            y_len = struct.unpack('!I', self.socket.recv(4))[0]
            y_bytes = self.socket.recv(y_len)
            self.mcc_y = crypto.bytes_to_int(y_bytes)
            
            # Parse message
            offset = 0
            
            # Parse p
            p_len = struct.unpack('!I', message[offset:offset+4])[0]
            offset += 4
            self.mcc_p = crypto.bytes_to_int(message[offset:offset+p_len])
            offset += p_len
            
            # Parse g
            g_len = struct.unpack('!I', message[offset:offset+4])[0]
            offset += 4
            self.mcc_g = crypto.bytes_to_int(message[offset:offset+g_len])
            offset += g_len
            
            # Parse SL
            self.mcc_sl = struct.unpack('!I', message[offset:offset+4])[0]
            offset += 4
            
            # Parse TS_0
            ts_0 = struct.unpack('!Q', message[offset:offset+8])[0]
            offset += 8
            
            # Parse MCC ID
            self.mcc_id = message[offset:].decode()
            
            print(f"[{self.drone_id}] Received parameters from {self.mcc_id}")
            print(f"[{self.drone_id}] Security Level: {self.mcc_sl} bits")
            
            # Security checks
            # 1. Check if SL meets our minimum requirement
            if self.mcc_sl < self.min_security_level:
                print(f"[{self.drone_id}] ✗ Security level {self.mcc_sl} below minimum {self.min_security_level}")
                return False
            
            # 2. Check if p's bit length matches claimed SL
            p_bit_length = self.mcc_p.bit_length()
            if abs(p_bit_length - self.mcc_sl) > 2:  # Tighter tolerance for security
                print(f"[{self.drone_id}] ✗ Prime bit length {p_bit_length} doesn't match SL {self.mcc_sl}")
                return False
            
            # 3. Verify signature
            message_hash = crypto.sha256_hash_int(message)
            if not crypto.elgamal_verify(message_hash, signature, (self.mcc_p, self.mcc_g, self.mcc_y)):
                print(f"[{self.drone_id}] ✗ Parameter signature verification failed")
                return False
            
            print(f"[{self.drone_id}] ✓ Parameters verified")
            
            # Generate drone keys using MCC's p and g for compatibility
            print(f"[{self.drone_id}] Generating ElGamal keys with MCC's domain parameters...")
            # Generate private key x in [1, p-2]
            x = crypto.secrets.randbelow(self.mcc_p - 2) + 1
            # Compute public key y = g^x mod p
            y = crypto.modular_exponentiation(self.mcc_g, x, self.mcc_p)
            self.keys = crypto.ElGamalKeys(self.mcc_p, self.mcc_g, x, y)
            print(f"[{self.drone_id}] Key generation complete")
            
            return True
            
        except Exception as e:
            print(f"[{self.drone_id}] Error receiving parameters: {e}")
            return False
    
    def send_auth_request(self) -> bool:
        """Phase 1A: Send authentication request"""
        try:
            # Generate random shared key (256 bits = 32 bytes)
            self.shared_key = crypto.generate_random_bytes(32)
            
            # Generate nonce
            rn_i = crypto.generate_random_bytes(32)
            
            # Get timestamp
            ts_i = int(time.time() * 1000)
            
            # Encrypt shared key with MCC's public key
            shared_key_int = crypto.bytes_to_int(self.shared_key)
            ciphertext = crypto.elgamal_encrypt(
                shared_key_int,
                (self.mcc_p, self.mcc_g, self.mcc_y)
            )
            cipher_bytes = crypto.serialize_elgamal_ciphertext(*ciphertext)
            
            # Build message to sign: TSi || RNi || IDDi || Ci (as per assignment)
            message_data = (
                struct.pack('!Q', ts_i) +
                rn_i +
                self.drone_id.encode() +
                cipher_bytes
            )
            
            # Sign message
            message_hash = crypto.sha256_hash_int(message_data)
            signature = crypto.elgamal_sign(
                message_hash,
                (self.keys.p, self.keys.g, self.keys.x)
            )
            sig_bytes = crypto.serialize_signature(*signature)
            
            # Serialize drone's public key to send to MCC
            drone_y_bytes = crypto.int_to_bytes(self.keys.y)
            
            # Build packet: Phase 1A format from assignment
            # ⟨TSi, RNi, IDDi, Ci, Y_drone, SignKRDi(TSi∥RNi∥IDDi∥Ci)⟩
            # Note: Including Y_drone so MCC can verify signature (keys are ephemeral per session)
            packet = (
                struct.pack('!B', OPCODE_AUTH_REQ) +
                struct.pack('!Q', ts_i) +
                rn_i +
                struct.pack('!I', len(self.drone_id)) + self.drone_id.encode() +
                struct.pack('!I', len(cipher_bytes)) + cipher_bytes +
                struct.pack('!I', len(drone_y_bytes)) + drone_y_bytes +
                struct.pack('!I', len(sig_bytes)) + sig_bytes
            )
            
            # Store for session key derivation
            self.ts_i = ts_i
            self.rn_i = rn_i
            
            self.socket.sendall(packet)
            print(f"[{self.drone_id}] Sent authentication request")
            
            return True
            
        except Exception as e:
            print(f"[{self.drone_id}] Error sending auth request: {e}")
            return False
    
    def receive_auth_response(self) -> bool:
        """Phase 1B: Receive and verify authentication response"""
        try:
            # Receive opcode
            opcode = struct.unpack('!B', self.socket.recv(1))[0]
            if opcode != OPCODE_AUTH_RES:
                print(f"[{self.drone_id}] Expected AUTH_RES, got {opcode}")
                return False
            
            # Receive message
            msg_len = struct.unpack('!I', self.socket.recv(4))[0]
            message = self.socket.recv(msg_len)
            
            # Receive signature
            sig_len = struct.unpack('!I', self.socket.recv(4))[0]
            sig_data = self.socket.recv(sig_len)
            signature = crypto.deserialize_signature(sig_data)
            
            # Verify signature
            message_hash = crypto.sha256_hash_int(message)
            if not crypto.elgamal_verify(message_hash, signature, (self.mcc_p, self.mcc_g, self.mcc_y)):
                print(f"[{self.drone_id}] ✗ MCC signature verification failed")
                return False
            
            # Parse message
            offset = 0
            ts_mcc = struct.unpack('!Q', message[offset:offset+8])[0]
            offset += 8
            
            rn_mcc = message[offset:offset+32]
            offset += 32
            
            # Parse MCC ID (with length prefix)
            mcc_id_len = struct.unpack('!I', message[offset:offset+4])[0]
            offset += 4
            mcc_id_bytes = message[offset:offset+mcc_id_len]
            offset += mcc_id_len
            
            # Rest is ciphertext
            cipher_data = message[offset:]
            ciphertext = crypto.deserialize_elgamal_ciphertext(cipher_data)
            
            # Decrypt to verify it's the same key
            # (In this demo, MCC encrypted with its own key, so we can't decrypt)
            # In production, MCC would encrypt with drone's public key
            
            # Derive session key
            self.session_key = crypto.derive_session_key(
                self.shared_key,
                self.ts_i,
                ts_mcc,
                self.rn_i,
                rn_mcc
            )
            
            print(f"[{self.drone_id}] Derived session key")
            print(f"[{self.drone_id}] ✓ Authentication response verified")
            
            return True
            
        except Exception as e:
            print(f"[{self.drone_id}] Error receiving auth response: {e}")
            import traceback
            traceback.print_exc()
            return False
    
    def send_session_confirmation(self) -> bool:
        """Phase 2: Send session key confirmation"""
        try:
            # Get timestamp
            ts_final = int(time.time() * 1000)
            
            # Compute HMAC
            message_data = self.drone_id.encode() + struct.pack('!Q', ts_final)
            hmac_tag = crypto.compute_hmac(self.session_key, message_data)
            
            # Build packet
            packet = (
                struct.pack('!B', OPCODE_SKCONFIRM) +
                struct.pack('!Q', ts_final) +
                hmac_tag
            )
            
            self.socket.sendall(packet)
            print(f"[{self.drone_id}] Sent session key confirmation")
            
            return True
            
        except Exception as e:
            print(f"[{self.drone_id}] Error sending session confirmation: {e}")
            return False
    
    def receive_success(self) -> bool:
        """Receive success confirmation"""
        try:
            opcode = struct.unpack('!B', self.socket.recv(1))[0]
            
            if opcode == OPCODE_SUCCESS:
                return True
            elif opcode == OPCODE_ERR_MISMATCH:
                print(f"[{self.drone_id}] ✗ MCC rejected authentication (HMAC mismatch)")
                return False
            else:
                print(f"[{self.drone_id}] Unexpected opcode: {opcode}")
                return False
                
        except Exception as e:
            print(f"[{self.drone_id}] Error receiving success: {e}")
            return False
    
    def run(self):
        """Main drone loop - receive and process commands"""
        if not self.authenticated:
            print(f"[{self.drone_id}] Not authenticated, cannot run")
            return
        
        print(f"[{self.drone_id}] Ready to receive commands...")
        
        try:
            while True:
                # Receive opcode
                data = self.socket.recv(1)
                if not data:
                    break
                
                opcode = struct.unpack('!B', data)[0]
                
                if opcode == OPCODE_GROUP_KEY:
                    self.receive_group_key()
                    
                elif opcode == OPCODE_GROUP_CMD:
                    self.receive_group_command()
                    
                elif opcode == OPCODE_SHUTDOWN:
                    print(f"[{self.drone_id}] Received shutdown command")
                    break
                    
                else:
                    print(f"[{self.drone_id}] Unknown opcode: {opcode}")
                    
        except Exception as e:
            print(f"[{self.drone_id}] Error in main loop: {e}")
        finally:
            self.disconnect()
    
    def receive_group_key(self):
        """Phase 3: Receive group key"""
        try:
            # Receive encrypted group key
            gk_len = struct.unpack('!I', self.socket.recv(4))[0]
            gk_encrypted = self.socket.recv(gk_len)
            
            # Receive IV
            iv = self.socket.recv(16)
            
            # Decrypt group key
            self.group_key = crypto.aes_decrypt_cbc(self.session_key, gk_encrypted, iv)
            
            print(f"[{self.drone_id}] Received and decrypted group key")
            
        except Exception as e:
            print(f"[{self.drone_id}] Error receiving group key: {e}")
    
    def receive_group_command(self):
        """Receive and process group command"""
        try:
            if not self.group_key:
                print(f"[{self.drone_id}] No group key available")
                return
            
            # Receive encrypted command
            cmd_len = struct.unpack('!I', self.socket.recv(4))[0]
            cmd_encrypted = self.socket.recv(cmd_len)
            
            # Receive IV
            iv = self.socket.recv(16)
            
            # Receive HMAC
            hmac_tag = self.socket.recv(32)
            
            # Verify HMAC
            if not crypto.verify_hmac(self.group_key, cmd_encrypted, hmac_tag):
                print(f"[{self.drone_id}] ✗ Command HMAC verification failed")
                return
            
            # Decrypt command
            command = crypto.aes_decrypt_cbc(self.group_key, cmd_encrypted, iv)
            command_str = command.decode()
            
            print(f"[{self.drone_id}] ✓ Received command: {command_str}")
            
            # Process command
            self.process_command(command_str)
            
        except Exception as e:
            print(f"[{self.drone_id}] Error receiving group command: {e}")
    
    def process_command(self, command: str):
        """Process received command"""
        print(f"[{self.drone_id}] Executing: {command}")
        
        # Demo: just acknowledge
        if command == "TAKEOFF":
            print(f"[{self.drone_id}] Taking off...")
        elif command == "LAND":
            print(f"[{self.drone_id}] Landing...")
        elif command == "HOVER":
            print(f"[{self.drone_id}] Hovering...")
        elif command.startswith("GOTO"):
            print(f"[{self.drone_id}] Moving to coordinates...")
        else:
            print(f"[{self.drone_id}] Command acknowledged")
    
    def disconnect(self):
        """Disconnect from MCC"""
        if self.socket:
            try:
                self.socket.close()
            except:
                pass
        print(f"[{self.drone_id}] Disconnected")


def main():
    """Main entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Drone Client')
    parser.add_argument('--id', required=True, help='Drone ID')
    parser.add_argument('--host', default='127.0.0.1', help='MCC host address')
    parser.add_argument('--port', type=int, default=9000, help='MCC port number')
    parser.add_argument('--min-security', type=int, default=2048,
                       help='Minimum security level in bits')
    
    args = parser.parse_args()
    
    drone = Drone(args.id, args.host, args.port, args.min_security)
    
    if drone.connect():
        drone.run()
    else:
        print(f"[{args.id}] Failed to connect to MCC")
        sys.exit(1)


if __name__ == '__main__':
    main()
