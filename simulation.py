import psutil
from encryption_manager import EncryptionManager
from data_logger import DataLogger
from Crypto.Random import get_random_bytes

def run_test(algorithm: str, group_size: int, message_size: int):
    key = get_random_bytes(32)  # AES-256 key
    message = get_random_bytes(message_size)

    enc_manager = EncryptionManager(algorithm)

    total_enc_time = 0
    total_dec_time = 0

    for _ in range(group_size):  # Encrypt for each user
        nonce, ciphertext, tag, enc_time = enc_manager.encrypt(message, key)
        _, dec_time = enc_manager.decrypt(nonce, ciphertext, tag, key)

        total_enc_time += enc_time
        total_dec_time += dec_time

    avg_enc_time = total_enc_time / group_size
    avg_dec_time = total_dec_time / group_size

    cpu_usage = psutil.cpu_percent()
    memory_usage = psutil.virtual_memory().percent
    overhead = len(ciphertext) - len(message)

    DataLogger.log_result(algorithm, group_size, message_size, enc_time, dec_time, overhead)
