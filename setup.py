#!/usr/bin/env python3
"""
Setup Script for Secure UAV C2 System
Automates key generation and registration
"""

import json
import sys
import crypto_utils


def setup_mcc():
    """Generate and save MCC keys"""
    print("\n" + "="*70)
    print("MCC KEY GENERATION")
    print("="*70 + "\n")
    
    print("Generating MCC ElGamal keys (2048-bit)...")
    print("This may take 10-15 seconds...\n")
    
    mcc_keys = crypto_utils.generate_elgamal_keys(2048)
    
    # Save public key
    mcc_public = {
        'p': mcc_keys['p'],
        'g': mcc_keys['g'],
        'y': mcc_keys['y']
    }
    
    with open('mcc_pubkey.json', 'w') as f:
        json.dump(mcc_public, f, indent=2)
    
    print("\n✓ MCC public key saved to: mcc_pubkey.json")
    print("  Share this file with all drones\n")
    
    # Save private key (securely in production!)
    mcc_private = {
        'p': mcc_keys['p'],
        'g': mcc_keys['g'],
        'x': mcc_keys['x'],
        'y': mcc_keys['y']
    }
    
    with open('mcc_keys.json', 'w') as f:
        json.dump(mcc_private, f, indent=2)
    
    print("✓ MCC private key saved to: mcc_keys.json")
    print("  ⚠️  KEEP THIS FILE SECURE - DO NOT SHARE!")
    
    print("\n" + "="*70 + "\n")
    
    return mcc_public


def setup_drone(drone_id):
    """Generate and save drone keys"""
    print("\n" + "="*70)
    print(f"DRONE KEY GENERATION: {drone_id}")
    print("="*70 + "\n")
    
    print(f"Generating {drone_id} ElGamal keys (2048-bit)...")
    print("This may take 10-15 seconds...\n")
    
    drone_keys = crypto_utils.generate_elgamal_keys(2048)
    
    # Save public key
    drone_public = {
        'p': drone_keys['p'],
        'g': drone_keys['g'],
        'y': drone_keys['y']
    }
    
    pubkey_file = f"{drone_id}_pubkey.json"
    with open(pubkey_file, 'w') as f:
        json.dump(drone_public, f, indent=2)
    
    print(f"\n✓ Drone public key saved to: {pubkey_file}")
    print("  Share this file with MCC for registration\n")
    
    # Save private key
    drone_private = {
        'p': drone_keys['p'],
        'g': drone_keys['g'],
        'x': drone_keys['x'],
        'y': drone_keys['y']
    }
    
    privkey_file = f"{drone_id}_keys.json"
    with open(privkey_file, 'w') as f:
        json.dump(drone_private, f, indent=2)
    
    print(f"✓ Drone private key saved to: {privkey_file}")
    print("  ⚠️  KEEP THIS FILE SECURE - DO NOT SHARE!")
    
    print("\n" + "="*70 + "\n")
    
    return drone_public


def register_drone_with_mcc(drone_id, drone_pubkey_file):
    """
    Generate code to register drone with MCC
    In production, this would be automated
    """
    print("\n" + "="*70)
    print(f"DRONE REGISTRATION: {drone_id}")
    print("="*70 + "\n")
    
    print("To register this drone with MCC, add the following code to mcc.py")
    print("after the MCC keys are generated:\n")
    
    print("```python")
    print(f"# Register {drone_id}")
    print(f"with open('{drone_pubkey_file}', 'r') as f:")
    print(f"    drone_pk = json.load(f)")
    print(f"add_drone_public_key('{drone_id}', drone_pk)")
    print("```")
    
    print("\nOr run this in MCC's Python console:")
    print(f"add_drone_public_key('{drone_id}', {drone_pubkey_file})")
    
    print("\n" + "="*70 + "\n")


def main():
    """Main setup workflow"""
    print("\n" + "="*70)
    print("SECURE UAV C2 SYSTEM - SETUP WIZARD")
    print("="*70)
    
    print("\nThis script will help you:")
    print("1. Generate MCC keys")
    print("2. Generate drone keys")
    print("3. Prepare registration instructions")
    print("\n" + "="*70 + "\n")
    
    # Setup MCC
    choice = input("Generate MCC keys? (y/n): ").strip().lower()
    if choice == 'y':
        mcc_pubkey = setup_mcc()
    else:
        print("Skipping MCC key generation")
        try:
            with open('mcc_pubkey.json', 'r') as f:
                mcc_pubkey = json.load(f)
            print("Loaded existing mcc_pubkey.json")
        except FileNotFoundError:
            print("ERROR: mcc_pubkey.json not found!")
            return
    
    # Setup drones
    print("\nHow many drones do you want to set up?")
    num_drones = int(input("Number of drones (e.g., 3): ").strip())
    
    drone_ids = []
    for i in range(1, num_drones + 1):
        default_id = f"DRONE_{i:03d}"
        drone_id = input(f"\nDrone {i} ID (default: {default_id}): ").strip()
        if not drone_id:
            drone_id = default_id
        
        drone_ids.append(drone_id)
        
        # Check if keys already exist
        pubkey_file = f"{drone_id}_pubkey.json"
        try:
            with open(pubkey_file, 'r') as f:
                print(f"Keys for {drone_id} already exist. Skipping...")
                continue
        except FileNotFoundError:
            pass
        
        # Generate keys
        drone_pubkey = setup_drone(drone_id)
    
    # Summary
    print("\n" + "="*70)
    print("SETUP COMPLETE")
    print("="*70)
    
    print("\nGenerated files:")
    print("  - mcc_pubkey.json (share with drones)")
    print("  - mcc_keys.json (keep secure)")
    
    for drone_id in drone_ids:
        print(f"  - {drone_id}_pubkey.json (share with MCC)")
        print(f"  - {drone_id}_keys.json (keep secure)")
    
    print("\n" + "="*70)
    print("NEXT STEPS")
    print("="*70)
    
    print("\n1. Register drone public keys with MCC:")
    print("   Add to mcc.py after key generation:\n")
    
    for drone_id in drone_ids:
        print(f"   with open('{drone_id}_pubkey.json', 'r') as f:")
        print(f"       add_drone_public_key('{drone_id}', json.load(f))")
        print()
    
    print("\n2. Start MCC server:")
    print("   python mcc.py")
    
    print("\n3. Start drone clients:")
    for drone_id in drone_ids:
        print(f"   python drone.py --id {drone_id} --mcc-pubkey mcc_pubkey.json")
    
    print("\n" + "="*70 + "\n")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nSetup interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n\nERROR: {e}")
        sys.exit(1)
