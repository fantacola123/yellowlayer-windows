"""Build the embedded IPv4 coordinate index from a DB-IP City Lite CSV gzip."""
import csv
import gzip
import socket
import struct
import sys

def ipv4(text):
    return int.from_bytes(socket.inet_pton(socket.AF_INET, text), "big")

def build(source, destination):
    unknown = (-32768, -32768, b"ZZ")
    previous = None
    end = -1
    with gzip.open(source, "rt", encoding="utf-8", newline="") as stream, open(destination, "wb") as out:
        for first, last, _, country, _, _, latitude, longitude in csv.reader(stream):
            if ":" in first:
                break  # DB-IP lists IPv4 ranges first, in ascending order.
            start = ipv4(first)
            if start <= end:
                raise ValueError("Overlapping address ranges")
            if start > end + 1 and previous != unknown:
                out.write(struct.pack("<Ihh2s", end + 1, *unknown))
                previous = unknown
            end = ipv4(last)
            coords = unknown if country == "ZZ" else (round(float(latitude)*100), round(float(longitude)*100), country.encode("ascii"))
            if coords != previous:
                out.write(struct.pack("<Ihh2s", start, *coords))
                previous = coords
        if end < 0xffffffff:
            out.write(struct.pack("<Ihh2s", end + 1, *unknown))

if __name__ == "__main__":
    build(*sys.argv[1:])
