# Modbus/TCP quick reference

Source: Modbus Application Protocol Specification V1.1b3 and

Modbus Messaging on TCP/IP Implementation Guide V1.0b (Modbus Organization).

Modbus/TCP has no authentication and no encryption. Any host that can reach

TCP port 502 can send read and write commands.

## MBAP header (7 bytes before every request and response)

| Field | Bytes | Meaning |
|---|---|---|
| Transaction ID | 2 | Matches a response to its request |
| Protocol ID | 2 | Always 0 for Modbus |
| Length | 2 | Number of bytes that FOLLOW this field (unit ID + PDU) |
| Unit ID | 1 | Addressed device, used behind gateways |

- A length field that does not match the bytes actually sent is a malformed frame.

- Normal traffic carries one request per TCP packet. Several requests in one packet is frame stacking.

## Function codes

| Code | Name | Changes the process? |
|---|---|---|
| 1 | Read Coils | No |
| 2 | Read Discrete Inputs | No |
| 3 | Read Holding Registers | No |
| 4 | Read Input Registers | No |
| 5 | Write Single Coil | Yes |
| 6 | Write Single Register | Yes |
| 15 | Write Multiple Coils | Yes |
| 16 | Write Multiple Registers | Yes |

## Quantity limits per request

| Request | Allowed quantity |
|---|---|
| Read Coils, Read Discrete Inputs | 1 to 2000 |
| Read Holding Registers, Read Input Registers | 1 to 125 |

Requests at these maximums from a device that normally reads one item suggest enumeration.

## Write Single Coil values

Only 0xFF00 (ON) and 0x0000 (OFF) are valid. Any other value is answered with exception code 03.

## Exception responses

The server answers with the function code + 0x80 (for example FC5 becomes 0x85),

followed by one exception code:

| Code | Name |
|---|---|
| 01 | Illegal Function |
| 02 | Illegal Data Address |
| 03 | Illegal Data Value |
| 04 | Server Device Failure |
| 05 | Acknowledge |
| 06 | Server Device Busy |

Many 03 exceptions after writes means invalid values are being sent repeatedly.
