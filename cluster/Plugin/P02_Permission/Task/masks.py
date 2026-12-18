def valid_mask(mask):
    return type(mask) is int and 0 <= mask <= 255 and not ((mask >> 4) & mask & 15)
def decision(mask, right):
    b=3-"RWXD".index(right)
    return "AUTO" if mask & (1<<b) else "REQUEST" if mask & (1<<(b+4)) else "DENY"
