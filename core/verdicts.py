def classify_verdict(bottleneck=None, hops=None, local_access_issue=False):
    """Classify network diagnostic data into one of 4 standardized verdicts."""
    if local_access_issue:
        return "Local/access issue", "Evidence points to Wi-Fi, gateway, modem, or local network."

    if not bottleneck or not hops:
        return "Inconclusive", "Not enough evidence; continue monitoring or run another test type."

    status = bottleneck.get("status")
    destination_hop = hops[-1]
    raw_dest_loss = destination_hop.get("loss", 0.0)
    destination_loss = float(raw_dest_loss) if raw_dest_loss is not None else 0.0
    destination_host = destination_hop.get("host")

    if status == "confirmed_persistent_loss":
        if destination_host != "???" and destination_loss == 0.0:
            return "Likely ICMP artifact", "Loss appears indicated but does not persist to destination."
        return "Real loss", "Loss begins at a hop and persists through the destination."

    if status == "likely_rate_limited":
        return "Likely ICMP artifact", "Intermediate hop shows loss likely caused by ICMP rate limiting."

    if status == "unconfirmed_intermediate_loss":
        return "Likely ICMP artifact", "Loss appears at one hop but disappears downstream."

    return "Inconclusive", "Not enough evidence; continue monitoring or run another test type."
