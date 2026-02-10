"""
Attack Demonstrations for Secure UAV C2 System
Demonstrates security vulnerabilities and how the system defends against them
"""

import socket
import struct
import time
import sys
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


class AttackDemonstrator:
    """Demonstrates various attacks against the C2 system"""
    
    def __init__(self, mcc_host: str = '127.0.0.1', mcc_port: int = 9000):
        self.mcc_host = mcc_host
        self.mcc_port = mcc_port
    
    def connect(self) -> socket.socket:
        """Create a new connection to MCC"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((self.mcc_host, self.mcc_port))
        return sock
    
    def recv_exact(self, sock: socket.socket, n: int) -> bytes:
        """Receive exactly n bytes from socket"""
        data = b''
        while len(data) < n:
            packet = sock.recv(n - len(data))
            if not packet:
                raise ConnectionError("Socket connection broken")
            data += packet
        return data
    
    def receive_parameters(self, sock: socket.socket) -> dict:
        """Receive initial parameters from MCC"""
        # Receive opcode
        opcode = struct.unpack('!B', self.recv_exact(sock, 1))[0]
        if opcode != OPCODE_PARAM_INIT:
            raise ValueError(f"Expected PARAM_INIT, got {opcode}")
        
        # Receive message
        msg_len = struct.unpack('!I', self.recv_exact(sock, 4))[0]
        message = self.recv_exact(sock, msg_len)
        
        # Receive signature
        sig_len = struct.unpack('!I', self.recv_exact(sock, 4))[0]
        sig_data = self.recv_exact(sock, sig_len)
        signature = crypto.deserialize_signature(sig_data)
        
        # Receive MCC public key
        y_len = struct.unpack('!I', self.recv_exact(sock, 4))[0]
        y_bytes = self.recv_exact(sock, y_len)
        mcc_y = crypto.bytes_to_int(y_bytes)
        
        # Parse message
        offset = 0
        
        p_len = struct.unpack('!I', message[offset:offset+4])[0]
        offset += 4
        mcc_p = crypto.bytes_to_int(message[offset:offset+p_len])
        offset += p_len
        
        g_len = struct.unpack('!I', message[offset:offset+4])[0]
        offset += 4
        mcc_g = crypto.bytes_to_int(message[offset:offset+g_len])
        offset += g_len
        
        mcc_sl = struct.unpack('!I', message[offset:offset+4])[0]
        offset += 4
        
        ts_0 = struct.unpack('!Q', message[offset:offset+8])[0]
        offset += 8
        
        mcc_id = message[offset:].decode()
        
        return {
            'p': mcc_p,
            'g': mcc_g,
            'y': mcc_y,
            'sl': mcc_sl,
            'ts_0': ts_0,
            'mcc_id': mcc_id,
            'message': message,
            'signature': signature
        }
    
    def attack_1_replay_attack(self):
        """
        Attack 1: Replay Attack
        Capture and replay Phase 1A authentication request
        
        Defense: Timestamps and nonces ensure freshness
        """
        print("\n" + "="*70)
        print("ATTACK 1: REPLAY ATTACK")
        print("="*70)
        print("Objective: Replay a captured authentication request")
        print("Expected Result: MCC rejects due to old timestamp\n")
        
        try:
            # First, make a legitimate connection
            print("[Attacker] Step 1: Capturing legitimate auth request...")
            sock1 = self.connect()
            params = self.receive_parameters(sock1)
            
            # Generate keys using MCC's parameters for compatibility
            print("[Attacker] Generating keys using MCC parameters...")
            keys = crypto.ElGamalKeys(
                p=params['p'],  # Use MCC's p
                g=params['g'],  # Use MCC's g  
                x=crypto.secrets.randbelow(params['p'] - 2) + 1,  # Generate private key
                y=0  # Will compute below
            )
            # Compute public key y = g^x mod p
            keys.y = crypto.modular_exponentiation(keys.g, keys.x, keys.p)
            
            # Create auth request using authorized drone ID
            shared_key = crypto.generate_random_bytes(32)
            rn_i = crypto.generate_random_bytes(32)
            ts_i = int(time.time() * 1000)
            
            shared_key_int = crypto.bytes_to_int(shared_key)
            ciphertext = crypto.elgamal_encrypt(
                shared_key_int,
                (params['p'], params['g'], params['y'])
            )
            cipher_bytes = crypto.serialize_elgamal_ciphertext(*ciphertext)
            
            # Use authorized drone ID for the attack
            drone_id = "DRONE-001"  # Use authorized ID
            
            # Build message to sign (assignment format: TSi || RNi || IDDi || Ci)
            message_data = (
                struct.pack('!Q', ts_i) +
                rn_i +
                drone_id.encode() +
                cipher_bytes
            )
            
            message_hash = crypto.sha256_hash_int(message_data)
            signature = crypto.elgamal_sign(
                message_hash,
                (params['p'], params['g'], keys.x)  # Use MCC's p, g for compatibility
            )
            sig_bytes = crypto.serialize_signature(*signature)
            
            # Serialize drone public key
            drone_y_bytes = crypto.int_to_bytes(keys.y)
            
            # Build captured packet (assignment protocol format + drone public key)
            captured_packet = (
                struct.pack('!B', OPCODE_AUTH_REQ) +
                struct.pack('!Q', ts_i) +
                rn_i +
                struct.pack('!I', len(drone_id)) + drone_id.encode() +
                struct.pack('!I', len(cipher_bytes)) + cipher_bytes +
                struct.pack('!I', len(drone_y_bytes)) + drone_y_bytes +
                struct.pack('!I', len(sig_bytes)) + sig_bytes
            )
            
            print(f"[Attacker] Captured packet with timestamp: {ts_i}")
            print(f"[Attacker] Sending original request as {drone_id}...")
            sock1.sendall(captured_packet)
            
            # Try to receive response
            try:
                sock1.settimeout(5.0)  # Set timeout to avoid hanging
                opcode = struct.unpack('!B', self.recv_exact(sock1, 1))[0]
                if opcode == OPCODE_AUTH_RES:
                    print(f"[Attacker] ✓ Original request accepted (opcode: {opcode})")
                    # Read the rest of the response
                    msg_len = struct.unpack('!I', self.recv_exact(sock1, 4))[0]
                    auth_resp_msg = self.recv_exact(sock1, msg_len)
                    sig_len = struct.unpack('!I', self.recv_exact(sock1, 4))[0] 
                    auth_resp_sig = self.recv_exact(sock1, sig_len)
                    
                    # Complete session confirmation to avoid MCC hanging
                    # Derive session key for proper HMAC
                    ts_mcc = struct.unpack('!Q', auth_resp_msg[0:8])[0]
                    rn_mcc = auth_resp_msg[8:40]
                    session_key = crypto.derive_session_key(shared_key, ts_i, ts_mcc, rn_i, rn_mcc)
                    
                    # Send session confirmation
                    ts_final = int(time.time() * 1000)
                    message_data = drone_id.encode() + struct.pack('!Q', ts_final)
                    hmac_tag = crypto.compute_hmac(session_key, message_data)
                    
                    confirm_packet = (
                        struct.pack('!B', OPCODE_SKCONFIRM) +
                        struct.pack('!Q', ts_final) +
                        hmac_tag
                    )
                    sock1.sendall(confirm_packet)
                    
                    # Read final success response
                    try:
                        final_opcode = struct.unpack('!B', self.recv_exact(sock1, 1))[0]
                        if final_opcode == OPCODE_SUCCESS:
                            print("[Attacker] ✓ Complete authentication successful")
                        else:
                            print(f"[Attacker] Final response: {final_opcode}")
                    except:
                        pass
                        
                elif opcode == OPCODE_ERR_MISMATCH:
                    print(f"[Attacker] ✗ Original request rejected (opcode: {opcode})")
                else:
                    print(f"[Attacker] Received response opcode: {opcode}")
            except Exception as e:
                print(f"[Attacker] Error in authentication flow: {e}")
            finally:
                sock1.close()
            
            # Wait a few seconds
            print("\n[Attacker] Step 2: Waiting 5 seconds...")
            time.sleep(5)
            
            # Now replay the packet
            print("[Attacker] Step 3: Replaying captured packet...")
            sock2 = self.connect()
            params2 = self.receive_parameters(sock2)
            
            current_time = int(time.time() * 1000)
            time_diff = current_time - ts_i
            print(f"[Attacker] Replaying packet with OLD timestamp: {ts_i}")
            print(f"[Attacker] Time difference: {time_diff}ms (should exceed 3000ms window)")
            
            sock2.sendall(captured_packet)
            
            # Try to receive response
            try:
                sock2.settimeout(5.0)  # Set timeout to avoid hanging
                opcode = struct.unpack('!B', self.recv_exact(sock2, 1))[0]
                if opcode == OPCODE_AUTH_RES:
                    print("[Attacker] ✗ VULNERABILITY: MCC accepted replayed packet!")
                elif opcode == OPCODE_ERR_MISMATCH:
                    print("[Attacker] ✓ DEFENSE SUCCESSFUL: MCC rejected replayed packet")
                else:
                    print(f"[Attacker] Unexpected response: {opcode}")
            except Exception as e:
                print(f"[Attacker] ✓ DEFENSE SUCCESSFUL: Connection closed or rejected ({e})")
            finally:
                sock2.close()
            
            print("\n[Analysis] The system uses timestamps and nonces to detect")
            print("[Analysis] replayed messages. Old packets are rejected.")
            
        except Exception as e:
            print(f"[Attacker] Attack failed with error: {e}")
            import traceback
            traceback.print_exc()
    
    def attack_2_mitm_parameter_tampering(self):
        """
        Attack 2: Man-in-the-Middle Parameter Tampering
        Modify the prime p in Phase 0 to use a weak value
        
        Defense: Digital signature verification detects tampering
        """
        print("\n" + "="*70)
        print("ATTACK 2: MitM PARAMETER TAMPERING")
        print("="*70)
        print("Objective: Replace strong 2048-bit prime with weak 512-bit prime")
        print("Expected Result: Signature verification fails\n")
        
        try:
            print("[Attacker] Intercepting parameter exchange...")
            sock = self.connect()
            params = self.receive_parameters(sock)
            
            original_p = params['p']
            original_g = params['g']
            sl = params['sl']
            mcc_y = params['y']
            signature = params['signature']
            message = params['message']
            
            print(f"[Attacker] Original prime bit length: {original_p.bit_length()}")
            print(f"[Attacker] Original security level: {sl}")
            
            # Generate WEAK prime
            print("\n[Attacker] Generating weak 512-bit prime...")
            weak_p = crypto.generate_prime(512)
            weak_g = 2
            
            print(f"[Attacker] Weak prime bit length: {weak_p.bit_length()}")
            print(f"[Attacker] But claiming security level: {sl}")
            
            # Build tampered message with weak prime
            weak_p_bytes = crypto.int_to_bytes(weak_p)
            weak_g_bytes = crypto.int_to_bytes(weak_g)
            
            # Parse timestamp and MCC ID from original message
            offset = 0
            p_len = struct.unpack('!I', message[offset:offset+4])[0]
            offset += 4 + p_len
            g_len = struct.unpack('!I', message[offset:offset+4])[0]
            offset += 4 + g_len
            offset += 4  # SL
            ts = struct.unpack('!Q', message[offset:offset+8])[0]
            offset += 8
            mcc_id = message[offset:].decode()
            
            tampered_message = (
                struct.pack('!I', len(weak_p_bytes)) + weak_p_bytes +
                struct.pack('!I', len(weak_g_bytes)) + weak_g_bytes +
                struct.pack('!I', sl) +
                struct.pack('!Q', ts) +
                mcc_id.encode()
            )
            
            print("\n[Attacker] Verifying if tampering is detectable...")
            
            # Check if signature verifies with ORIGINAL message
            original_hash = crypto.sha256_hash_int(message)
            print(f"[Attacker] Original signature valid: {crypto.elgamal_verify(original_hash, signature, (original_p, original_g, mcc_y))}")
            
            # Check if signature verifies with TAMPERED message
            tampered_hash = crypto.sha256_hash_int(tampered_message)
            tampered_valid = crypto.elgamal_verify(tampered_hash, signature, (original_p, original_g, mcc_y))
            
            if tampered_valid:
                print("[Attacker] ✗ VULNERABILITY: Tampered message signature still valid!")
            else:
                print("[Attacker] ✓ DEFENSE SUCCESSFUL: Tampered message signature invalid!")
            
            print("\n[Analysis] Digital signatures are computed over the entire message")
            print("[Analysis] including p and g. Any tampering breaks the signature.")
            print("[Analysis] Additionally, drones verify that len(p) ≈ SL.")
            
            sock.close()
            
        except Exception as e:
            print(f"[Attacker] Attack analysis completed with exception: {e}")
    
    def attack_3_unauthorized_access(self):
        """
        Attack 3: Unauthorized Access
        Unknown drone (not in MCC's registry) attempts to connect
        
        Defense: Only pre-registered drones with known public keys can authenticate
        """
        print("\n" + "="*70)
        print("ATTACK 3: UNAUTHORIZED ACCESS ATTEMPT")
        print("="*70)
        print("Objective: Unknown drone attempts authentication")
        print("Expected Result: System allows or rejects based on policy\n")
        
        try:
            print("[Attacker] Attempting to connect as unknown drone...")
            sock = self.connect()
            params = self.receive_parameters(sock)
            
            print("[Attacker] Received parameters from MCC")
            
            # Generate keys using MCC's domain parameters (p, g)
            # This ensures cryptographic correctness - signature will verify
            # The attack tests authorization (drone registry), not crypto validity
            print("[Attacker] Generating unauthorized keys using MCC's domain parameters...")
            
            # Use MCC's p and g, but generate own private/public key pair
            rogue_x = crypto.secrets.randbelow(params['p'] - 2) + 1
            rogue_y = crypto.modular_exponentiation(params['g'], rogue_x, params['p'])
            
            print(f"[Attacker] Rogue drone using MCC's p (bit length: {params['p'].bit_length()})")
            print(f"[Attacker] Generated private key x and public key y = g^x mod p")
            
            # Try to authenticate
            shared_key = crypto.generate_random_bytes(32)
            rn_i = crypto.generate_random_bytes(32)
            ts_i = int(time.time() * 1000)
            
            shared_key_int = crypto.bytes_to_int(shared_key)
            ciphertext = crypto.elgamal_encrypt(
                shared_key_int,
                (params['p'], params['g'], params['y'])
            )
            cipher_bytes = crypto.serialize_elgamal_ciphertext(*ciphertext)
            
            # Use unauthorized drone ID
            drone_id = "ROGUE-DRONE-666"
            
            # Build message to sign (assignment format: TSi || RNi || IDDi || Ci)
            message_data = (
                struct.pack('!Q', ts_i) +
                rn_i +
                drone_id.encode() +
                cipher_bytes
            )
            
            message_hash = crypto.sha256_hash_int(message_data)
            # Sign with MCC's domain parameters - signature will be cryptographically valid
            signature = crypto.elgamal_sign(
                message_hash,
                (params['p'], params['g'], rogue_x)
            )
            sig_bytes = crypto.serialize_signature(*signature)
            
            # Serialize rogue drone's public key
            rogue_y_bytes = crypto.int_to_bytes(rogue_y)
            
            # Build packet (assignment protocol format + drone public key)
            packet = (
                struct.pack('!B', OPCODE_AUTH_REQ) +
                struct.pack('!Q', ts_i) +
                rn_i +
                struct.pack('!I', len(drone_id)) + drone_id.encode() +
                struct.pack('!I', len(cipher_bytes)) + cipher_bytes +
                struct.pack('!I', len(rogue_y_bytes)) + rogue_y_bytes +
                struct.pack('!I', len(sig_bytes)) + sig_bytes
            )
            
            print(f"[Attacker] Sending auth request as {drone_id}...")
            sock.sendall(packet)
            
            # Wait for response
            try:
                sock.settimeout(5.0)  # Set timeout to avoid hanging
                opcode = struct.unpack('!B', self.recv_exact(sock, 1))[0]
                
                if opcode == OPCODE_AUTH_RES:
                    print("[Attacker] ✗ VULNERABILITY: MCC accepted unauthorized drone!")
                    print("[Attacker] This should not happen with proper drone registry")
                    
                    # Complete session confirmation even if accepted (shouldn't happen)
                    try:
                        msg_len = struct.unpack('!I', self.recv_exact(sock, 4))[0]
                        auth_resp_msg = self.recv_exact(sock, msg_len)
                        sig_len = struct.unpack('!I', self.recv_exact(sock, 4))[0] 
                        auth_resp_sig = self.recv_exact(sock, sig_len)
                        
                        # Derive session key and send confirmation
                        ts_mcc = struct.unpack('!Q', auth_resp_msg[0:8])[0]
                        rn_mcc = auth_resp_msg[8:40]
                        session_key = crypto.derive_session_key(shared_key, ts_i, ts_mcc, rn_i, rn_mcc)
                        
                        ts_final = int(time.time() * 1000)
                        message_data = drone_id.encode() + struct.pack('!Q', ts_final)
                        hmac_tag = crypto.compute_hmac(session_key, message_data)
                        
                        confirm_packet = (
                            struct.pack('!B', OPCODE_SKCONFIRM) +
                            struct.pack('!Q', ts_final) +
                            hmac_tag
                        )
                        sock.sendall(confirm_packet)
                        
                        # Read final response
                        final_opcode = struct.unpack('!B', self.recv_exact(sock, 1))[0]
                        print(f"[Attacker] Final response: {final_opcode}")
                    except:
                        pass
                    
                elif opcode == OPCODE_ERR_MISMATCH:
                    print("[Attacker] ✓ DEFENSE SUCCESSFUL: MCC rejected unauthorized drone")
                    print("[Attacker] Drone registry successfully blocked rogue device")
                else:
                    print(f"[Attacker] Received unexpected opcode: {opcode}")
            except Exception as e:
                print(f"[Attacker] ✓ DEFENSE SUCCESSFUL: Connection rejected ({e})")
            finally:
                sock.close()
            
            print("\n[Analysis] This attack demonstrates the need for authorization control:")
            print("[Analysis] 1. Rogue drone uses MCC's (p,g) - signature is cryptographically VALID")
            print("[Analysis] 2. But drone ID 'ROGUE-DRONE-666' is NOT in authorized registry")
            print("[Analysis] 3. System must reject based on identity, not just crypto correctness")
            print("[Analysis] 4. Requires PKI with pre-registered drone IDs (DRONE-001 to DRONE-005)")
            print("[Analysis] 5. Without registry, any cryptographically valid drone could connect")
            
        except Exception as e:
            print(f"[Attacker] Attack demonstration completed: {e}")
    
def main():
    """Run all attack demonstrations"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Attack Demonstrations')
    parser.add_argument('--host', default='127.0.0.1', help='MCC host address')
    parser.add_argument('--port', type=int, default=9000, help='MCC port number')
    parser.add_argument('-a', '--attack', type=int, choices=[1,2,3], 
                       help='Run specific attack (1-3), or all if not specified')
    
    args = parser.parse_args()
    
    attacker = AttackDemonstrator(args.host, args.port)
    
    print("="*70)
    print("SECURE UAV C2 SYSTEM - ATTACK DEMONSTRATIONS")
    print("="*70)
    print("\nThis script demonstrates various attacks and how the system defends")
    print("against them. Make sure the MCC server is running before proceeding.\n")
    
    # Attack 1: Replay Attack
    if args.attack is None or args.attack == 1:
        if args.attack is None:
            input("Press Enter to start Attack 1 (Replay Attack)...")
        attacker.attack_1_replay_attack()
    
    # Attack 2: MitM Parameter Tampering  
    if args.attack is None or args.attack == 2:
        if args.attack is None:
            input("\nPress Enter to start Attack 2 (MitM Parameter Tampering)...")
        attacker.attack_2_mitm_parameter_tampering()
    
    # Attack 3: Unauthorized Access
    if args.attack is None or args.attack == 3:
        if args.attack is None:
            input("\nPress Enter to start Attack 3 (Unauthorized Access)...")
        attacker.attack_3_unauthorized_access()
    
    print("\n" + "="*70)
    print("ATTACK DEMONSTRATIONS COMPLETE")
    print("="*70)
    print("\nSummary:")
    print("✓ Replay Attack: Defended by timestamps and nonces")
    print("✓ MitM Tampering: Defended by digital signatures")
    print("⚠ Unauthorized Access: Requires PKI implementation")


if __name__ == '__main__':
    main()
