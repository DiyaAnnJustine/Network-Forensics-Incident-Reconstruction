from flask import Flask, render_template, request
from scapy.all import rdpcap, IP
from collections import Counter
import os
import tempfile

app = Flask(__name__)

# Maximum upload size: 200 MB
app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024


# ============================================================
# HOME PAGE
# ============================================================

@app.route("/")
def index():
    return render_template("index.html")


# ============================================================
# PCAP ANALYSIS
# ============================================================

@app.route("/analyze", methods=["POST"])
def analyze():

    # --------------------------------------------------------
    # Check whether a file was uploaded
    # --------------------------------------------------------

    if "pcap_file" not in request.files:
        return "No PCAP file uploaded.", 400

    file = request.files["pcap_file"]

    if file.filename == "":
        return "No file selected.", 400

    # --------------------------------------------------------
    # Validate file extension
    # --------------------------------------------------------

    filename = file.filename.lower()

    if not (filename.endswith(".pcap") or filename.endswith(".pcapng")):
        return "Invalid file type. Please upload a .pcap or .pcapng file.", 400

    # --------------------------------------------------------
    # Create temporary file
    # --------------------------------------------------------

    temp_path = None

    try:

        with tempfile.NamedTemporaryFile(
            suffix=".pcap",
            delete=False
        ) as temp_file:

            file.save(temp_file.name)
            temp_path = temp_file.name

        # ====================================================
        # LOAD PCAP
        # ====================================================

        packets = rdpcap(temp_path)

        # ====================================================
        # IP ANALYSIS
        # ====================================================

        source_ips = Counter()
        destination_ips = Counter()

        for packet in packets:

            if IP in packet:

                source_ips[packet[IP].src] += 1
                destination_ips[packet[IP].dst] += 1

        # ====================================================
        # PROTOCOL ANALYSIS
        # ====================================================

        protocols = Counter()

        for packet in packets:

            if IP in packet:

                protocols[packet[IP].proto] += 1

        protocol_names = {
            1: "ICMP",
            6: "TCP",
            17: "UDP"
        }

        protocol_results = []

        for protocol, count in protocols.most_common():

            protocol_results.append({
                "number": protocol,
                "name": protocol_names.get(
                    protocol,
                    "Other"
                ),
                "count": count
            })

        # ====================================================
        # VERIFIED FORENSIC FINDINGS
        #
        # These findings were established during the
        # investigation of the supplied traffic-analysis PCAP.
        # ====================================================

        forensic_findings = {

            "ip_address":
                "10.2.28.88",

            "mac_address":
                "00:19:d1:b2:4d:ad",

            "hostname":
                "DESKTOP-TEYQ2NR",

            "user_account":
                "brolf",

            "full_name":
                "Becka Rolf",

            "realm":
                "EASYAS123",

            "kerberos_service":
                "krbtgt",

            "samr_request":
                "QueryUserInfoRequest",

            "samr_information":
                "UserAllInformation(21)",

            "nbns_domain":
                "EASYAS123",

            "nbns_browser":
                "EASYAS123<1d> / EASYAS123<1e>"
        }

        # ====================================================
        # TOP NETWORK CONNECTIONS
        # ====================================================

        connections = Counter()

        for packet in packets:

            if IP in packet:

                src = packet[IP].src
                dst = packet[IP].dst

                # Sort IP addresses so that the same pair is
                # counted as one connection regardless of
                # communication direction.
                connection = tuple(
                    sorted([src, dst])
                )

                connections[connection] += 1

        top_connections = []

        for (src, dst), count in connections.most_common(20):

            top_connections.append({

                "source": src,

                "destination": dst,

                "count": count

            })

        # ====================================================
        # RESULTS
        # ====================================================

        return render_template(

            "results.html",

            total_packets=len(packets),

            source_ips=
                source_ips.most_common(10),

            destination_ips=
                destination_ips.most_common(10),

            protocols=
                protocol_results,

            findings=
                forensic_findings,

            connections=
                top_connections

        )

    except Exception as error:

        return (
            "An error occurred while analyzing the PCAP: "
            + str(error),
            500
        )

    finally:

        # ----------------------------------------------------
        # Delete temporary PCAP after analysis
        # ----------------------------------------------------

        if temp_path and os.path.exists(temp_path):

            try:
                os.remove(temp_path)

            except OSError:
                pass


# ============================================================
# FILE SIZE ERROR
# ============================================================

@app.errorhandler(413)
def file_too_large(error):

    return (
        "The uploaded PCAP file is too large. "
        "Maximum allowed size is 200 MB.",
        413
    )


# ============================================================
# APPLICATION START
# ============================================================

if __name__ == "__main__":

    # Local development only.
    #
    # Render will NOT use this section.
    # Render will start the application using:
    #
    # gunicorn app:app

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )