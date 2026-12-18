import AgentAccessProtocol
import Foundation

public struct LoopbackTarget: Equatable, Hashable, Sendable {
    public let port: UInt16
    public let expectedPath: String?
    public let host: String

    public init(port: UInt16, expectedPath: String?, host: String = "127.0.0.1") {
        self.port = port
        self.expectedPath = expectedPath.map(Self.normalizePath)
        self.host = host
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            .lowercased()
    }

    public var defaultHostHeader: String {
        let formattedHost = host == "::1" ? "[::1]" : (host.isEmpty ? "127.0.0.1" : host)
        return port == 80 ? formattedHost : "\(formattedHost):\(port)"
    }

    public static func normalizePath(_ path: String) -> String {
        if path.isEmpty {
            return "/"
        }
        return path.hasPrefix("/") ? path : "/\(path)"
    }
}

public struct ParsedLoopbackHTTPRequest: Equatable, Sendable {
    public let method: String
    public let path: String
    public let pathAndQuery: String
    public let hostHeader: String?
    public let headers: [Agentaccess_V1_HTTPHeader]
    public let body: Data

    public init(
        method: String,
        path: String,
        pathAndQuery: String,
        hostHeader: String?,
        headers: [Agentaccess_V1_HTTPHeader],
        body: Data
    ) {
        self.method = method
        self.path = path
        self.pathAndQuery = pathAndQuery
        self.hostHeader = hostHeader
        self.headers = headers
        self.body = body
    }
}

public enum LoopbackHTTPParseResult: Equatable, Sendable {
    case incomplete
    case complete(ParsedLoopbackHTTPRequest)
}

public enum LoopbackForwarderError: Error, LocalizedError, Equatable, Sendable {
    case invalidPort(UInt16)
    case malformedHTTPRequest(String)
    case bodyTooLarge(Int)
    case bindFailed(String)
    case readTimedOut

    public var errorDescription: String? {
        switch self {
        case .invalidPort(let port):
            return "Invalid loopback port \(port)."
        case .malformedHTTPRequest(let detail):
            return "Malformed loopback HTTP request: \(detail)"
        case .bodyTooLarge(let size):
            return "Loopback HTTP body exceeds limit (\(size) bytes)."
        case .bindFailed(let detail):
            return "Unable to bind loopback listener: \(detail)"
        case .readTimedOut:
            return "Timed out waiting for complete loopback HTTP request."
        }
    }
}

public enum LoopbackHTTPCodec {
    public static let maxHeaderBytes = 64 * 1024
    public static let maxBodyBytes = AgentAccessConstants.maxLoopbackBodyBytes
    public static let maxTrailerBytes = 16 * 1024
    public static let maxWireBytes = maxHeaderBytes + maxBodyBytes + maxTrailerBytes + 64 * 1024
    public static let maxChunkLineBytes = 1024
    public static let defaultReadTimeout: Duration = .seconds(15)

    private static let headerTerminator = Data("\r\n\r\n".utf8)
    private static let crlf = Data("\r\n".utf8)

    private static let hopByHopHeaders: Set<String> = [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "host",
    ]

    public static func parseRequest(_ data: Data) throws -> LoopbackHTTPParseResult {
        if data.count > maxWireBytes {
            throw LoopbackForwarderError.bodyTooLarge(data.count)
        }

        guard let headerEndRange = data.range(of: headerTerminator) else {
            if data.count > maxHeaderBytes {
                throw LoopbackForwarderError.malformedHTTPRequest("headers exceed \(maxHeaderBytes) bytes")
            }
            return .incomplete
        }

        let headerData = data[..<headerEndRange.lowerBound]
        if headerData.count > maxHeaderBytes {
            throw LoopbackForwarderError.malformedHTTPRequest("headers exceed \(maxHeaderBytes) bytes")
        }

        guard let headerText = String(data: headerData, encoding: .utf8)
            ?? String(data: headerData, encoding: .isoLatin1) else {
            throw LoopbackForwarderError.malformedHTTPRequest("non-decodable HTTP headers")
        }

        let lines = headerText.components(separatedBy: "\r\n")
        guard let requestLine = lines.first, !requestLine.isEmpty else {
            throw LoopbackForwarderError.malformedHTTPRequest("missing request line")
        }
        guard !containsBareLineBreakOrNUL(requestLine) else {
            throw LoopbackForwarderError.malformedHTTPRequest("invalid control character in request line")
        }

        let requestParts = requestLine.split(separator: " ", omittingEmptySubsequences: false)
        guard requestParts.count == 3 else {
            throw LoopbackForwarderError.malformedHTTPRequest("invalid request line")
        }

        let rawMethod = String(requestParts[0])
        let rawTarget = String(requestParts[1])
        let version = String(requestParts[2])

        guard rawMethod.count <= 32, isValidHTTPToken(rawMethod) else {
            throw LoopbackForwarderError.malformedHTTPRequest("invalid HTTP method")
        }
        let method = rawMethod.uppercased()

        guard version == "HTTP/1.1" || version == "HTTP/1.0" else {
            throw LoopbackForwarderError.malformedHTTPRequest("unsupported HTTP version \(version)")
        }

        let (path, pathAndQuery) = try parseOriginFormTarget(rawTarget)

        var hostHeader: String?
        var seenHost = false
        var headers: [Agentaccess_V1_HTTPHeader] = []
        var contentLength: Int?
        var seenContentLength = false
        var seenTransferEncoding = false
        var isChunked = false

        for line in lines.dropFirst() {
            if line.isEmpty {
                throw LoopbackForwarderError.malformedHTTPRequest("unexpected empty header line")
            }
            if line.hasPrefix(" ") || line.hasPrefix("\t") {
                throw LoopbackForwarderError.malformedHTTPRequest("obsolete header line folding is not permitted")
            }
            guard !containsBareLineBreakOrNUL(line) else {
                throw LoopbackForwarderError.malformedHTTPRequest("invalid control character in header")
            }
            guard let colonIndex = line.firstIndex(of: ":") else {
                throw LoopbackForwarderError.malformedHTTPRequest("header missing colon")
            }

            let name = String(line[..<colonIndex])
            guard isValidHTTPToken(name) else {
                throw LoopbackForwarderError.malformedHTTPRequest("invalid header name")
            }

            let rawValue = String(line[line.index(after: colonIndex)...])
            let value = trimHTTPOWS(rawValue)
            guard isValidHeaderValue(value) else {
                throw LoopbackForwarderError.malformedHTTPRequest("invalid header value")
            }

            let lowerName = name.lowercased()
            if lowerName == "host" {
                if seenHost {
                    throw LoopbackForwarderError.malformedHTTPRequest("duplicate Host header")
                }
                seenHost = true
                guard !value.isEmpty else {
                    throw LoopbackForwarderError.malformedHTTPRequest("empty Host header")
                }
                hostHeader = value
                continue
            }

            if lowerName == "content-length" {
                if seenContentLength {
                    throw LoopbackForwarderError.malformedHTTPRequest("duplicate Content-Length header")
                }
                seenContentLength = true
                guard !value.isEmpty, value.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }) else {
                    throw LoopbackForwarderError.malformedHTTPRequest("invalid Content-Length")
                }
                guard let parsedLen = Int(value), parsedLen >= 0 else {
                    throw LoopbackForwarderError.bodyTooLarge(maxBodyBytes + 1)
                }
                if parsedLen > maxBodyBytes {
                    throw LoopbackForwarderError.bodyTooLarge(parsedLen)
                }
                contentLength = parsedLen
                continue
            }

            if lowerName == "transfer-encoding" {
                if seenTransferEncoding {
                    throw LoopbackForwarderError.malformedHTTPRequest("duplicate Transfer-Encoding header")
                }
                seenTransferEncoding = true
                guard value.lowercased() == "chunked" else {
                    throw LoopbackForwarderError.malformedHTTPRequest("unsupported Transfer-Encoding: \(value)")
                }
                isChunked = true
                continue
            }

            if hopByHopHeaders.contains(lowerName) {
                continue
            }

            var header = Agentaccess_V1_HTTPHeader()
            header.name = name
            header.value = value
            headers.append(header)
        }

        if seenContentLength && seenTransferEncoding {
            throw LoopbackForwarderError.malformedHTTPRequest("conflicting Content-Length and Transfer-Encoding headers")
        }
        if version == "HTTP/1.1" && !seenHost {
            throw LoopbackForwarderError.malformedHTTPRequest("missing Host header")
        }

        let bodySlice = Data(data[headerEndRange.upperBound...])
        let body: Data
        if isChunked {
            guard let decoded = try decodeChunkedBody(bodySlice) else {
                return .incomplete
            }
            body = decoded
        } else if let contentLength, contentLength > 0 {
            if bodySlice.count < contentLength {
                return .incomplete
            }
            body = Data(bodySlice.prefix(contentLength))
        } else {
            body = Data()
        }

        return .complete(
            ParsedLoopbackHTTPRequest(
                method: method,
                path: path,
                pathAndQuery: pathAndQuery,
                hostHeader: hostHeader,
                headers: headers,
                body: body
            )
        )
    }

    public static func serializeResponse(_ response: Agentaccess_V1_LoopbackHTTPResponse) -> Data {
        let trimmedError = response.errorMessage.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedError.isEmpty && !(100...599).contains(response.statusCode) {
            return localTextResponse(statusCode: 502, reason: "Bad Gateway", body: trimmedError)
        }

        guard (100...599).contains(response.statusCode) else {
            return localTextResponse(statusCode: 502, reason: "Bad Gateway", body: "Invalid upstream status code")
        }

        guard response.body.count <= maxBodyBytes else {
            return localTextResponse(statusCode: 502, reason: "Bad Gateway", body: "Upstream response body exceeds limit")
        }

        let statusCode = Int(response.statusCode)
        let reason = reasonPhrase(for: statusCode)
        let suppressBody = (100...199).contains(statusCode) || statusCode == 204 || statusCode == 304

        var head = "HTTP/1.1 \(statusCode) \(reason)\r\n"
        for header in response.headers {
            let cleanName = trimHTTPOWS(header.name)
            guard !cleanName.isEmpty, isValidHTTPToken(cleanName) else {
                return localTextResponse(statusCode: 502, reason: "Bad Gateway", body: "Invalid upstream response header name")
            }
            if hopByHopHeaders.contains(cleanName.lowercased()) {
                continue
            }
            guard !containsBareLineBreakOrNUL(header.value), isValidHeaderValue(header.value) else {
                return localTextResponse(statusCode: 502, reason: "Bad Gateway", body: "Invalid upstream response header value")
            }
            let cleanValue = trimHTTPOWS(header.value)
            head += "\(cleanName): \(cleanValue)\r\n"
        }

        if !suppressBody {
            head += "Content-Length: \(response.body.count)\r\n"
        }
        head += "Connection: close\r\n\r\n"

        var output = Data(head.utf8)
        if !suppressBody && !response.body.isEmpty {
            output.append(response.body)
        }
        return output
    }

    public static func localFaviconResponse() -> Data {
        Data("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".utf8)
    }

    public static func localNotFoundResponse() -> Data {
        localTextResponse(statusCode: 404, reason: "Not Found", body: "Not Found")
    }

    public static func localBadRequestResponse() -> Data {
        localTextResponse(statusCode: 400, reason: "Bad Request", body: "Bad Request")
    }

    public static func localRequestTimeoutResponse() -> Data {
        localTextResponse(statusCode: 408, reason: "Request Timeout", body: "Request Timeout")
    }

    private static func localTextResponse(statusCode: Int, reason: String, body: String) -> Data {
        let bodyData = Data(body.utf8)
        let head = "HTTP/1.1 \(statusCode) \(reason)\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: \(bodyData.count)\r\nConnection: close\r\n\r\n"
        var out = Data(head.utf8)
        out.append(bodyData)
        return out
    }

    private static func parseOriginFormTarget(_ rawTarget: String) throws -> (path: String, pathAndQuery: String) {
        guard !rawTarget.isEmpty else {
            throw LoopbackForwarderError.malformedHTTPRequest("empty request target")
        }
        guard rawTarget.hasPrefix("/") else {
            throw LoopbackForwarderError.malformedHTTPRequest("request target must be origin-form starting with '/'")
        }
        for byte in rawTarget.utf8 {
            // Disallow whitespace, control characters, '#', and non-ASCII bytes in request-target.
            if byte <= 0x20 || byte >= 0x7F || byte == 0x23 {
                throw LoopbackForwarderError.malformedHTTPRequest("invalid character in request target")
            }
        }

        if let qIdx = rawTarget.firstIndex(of: "?") {
            let path = String(rawTarget[..<qIdx])
            guard path.hasPrefix("/") else {
                throw LoopbackForwarderError.malformedHTTPRequest("request path must start with '/'")
            }
            return (path, rawTarget)
        }
        return (rawTarget, rawTarget)
    }

    private static func decodeChunkedBody(_ data: Data) throws -> Data? {
        var offset = data.startIndex
        var decoded = Data()

        while true {
            guard let lineEnd = data[offset...].range(of: crlf) else {
                if data.distance(from: offset, to: data.endIndex) > maxChunkLineBytes {
                    throw LoopbackForwarderError.malformedHTTPRequest("chunk size line exceeds limit")
                }
                return nil
            }
            let sizeLineData = data[offset..<lineEnd.lowerBound]
            guard sizeLineData.count <= maxChunkLineBytes else {
                throw LoopbackForwarderError.malformedHTTPRequest("chunk size line exceeds limit")
            }
            guard let sizeLine = String(data: sizeLineData, encoding: .ascii),
                  !containsBareLineBreakOrNUL(sizeLine) else {
                throw LoopbackForwarderError.malformedHTTPRequest("invalid chunk size line")
            }

            let hexPart: String
            if let semiIdx = sizeLine.firstIndex(of: ";") {
                hexPart = String(sizeLine[..<semiIdx])
                let extPart = String(sizeLine[sizeLine.index(after: semiIdx)...])
                guard isValidHeaderValue(extPart) else {
                    throw LoopbackForwarderError.malformedHTTPRequest("invalid chunk extension")
                }
            } else {
                hexPart = sizeLine
            }

            guard !hexPart.isEmpty,
                  hexPart.count <= 16,
                  hexPart.utf8.allSatisfy(isASCIIHexDigit),
                  let chunkSize = UInt64(hexPart, radix: 16) else {
                throw LoopbackForwarderError.malformedHTTPRequest("invalid chunk size")
            }
            offset = lineEnd.upperBound

            if chunkSize == 0 {
                // Consume final CRLF (or optional trailer headers ending in CRLFCRLF, capped at maxTrailerBytes).
                if data[offset...].starts(with: crlf) {
                    return decoded
                }
                if let trailerEnd = data[offset...].range(of: headerTerminator) {
                    let trailerCount = data.distance(from: offset, to: trailerEnd.lowerBound)
                    guard trailerCount <= maxTrailerBytes else {
                        throw LoopbackForwarderError.malformedHTTPRequest("chunk trailers exceed \(maxTrailerBytes) bytes")
                    }
                    let trailerData = data[offset..<trailerEnd.lowerBound]
                    try validateTrailers(trailerData)
                    return decoded
                }
                let bufferedTrailers = data.distance(from: offset, to: data.endIndex)
                if bufferedTrailers > maxTrailerBytes {
                    throw LoopbackForwarderError.malformedHTTPRequest("chunk trailers exceed \(maxTrailerBytes) bytes")
                }
                return nil
            }

            // Overflow-safe bounds check BEFORE adding chunkSize to decoded.count.
            let remainingCapacity = maxBodyBytes - decoded.count
            guard chunkSize <= UInt64(remainingCapacity) else {
                throw LoopbackForwarderError.bodyTooLarge(maxBodyBytes + 1)
            }
            let chunkCount = Int(chunkSize)

            guard data.distance(from: offset, to: data.endIndex) >= chunkCount + 2 else {
                return nil
            }
            let chunkEnd = data.index(offset, offsetBy: chunkCount)
            decoded.append(data[offset..<chunkEnd])

            let trailingEnd = data.index(chunkEnd, offsetBy: 2)
            guard data[chunkEnd..<trailingEnd] == crlf else {
                throw LoopbackForwarderError.malformedHTTPRequest("missing CRLF after chunk")
            }
            offset = trailingEnd
        }
    }

    private static func validateTrailers(_ trailerData: Data) throws {
        guard let text = String(data: trailerData, encoding: .utf8)
            ?? String(data: trailerData, encoding: .isoLatin1) else {
            throw LoopbackForwarderError.malformedHTTPRequest("non-decodable chunk trailers")
        }
        let lines = text.components(separatedBy: "\r\n")
        for line in lines {
            if line.isEmpty {
                throw LoopbackForwarderError.malformedHTTPRequest("unexpected empty trailer line")
            }
            if line.hasPrefix(" ") || line.hasPrefix("\t") {
                throw LoopbackForwarderError.malformedHTTPRequest("obsolete trailer folding is not permitted")
            }
            guard !containsBareLineBreakOrNUL(line),
                  let colonIdx = line.firstIndex(of: ":") else {
                throw LoopbackForwarderError.malformedHTTPRequest("malformed chunk trailer")
            }
            let name = String(line[..<colonIdx])
            let value = trimHTTPOWS(String(line[line.index(after: colonIdx)...]))
            guard isValidHTTPToken(name), isValidHeaderValue(value) else {
                throw LoopbackForwarderError.malformedHTTPRequest("invalid chunk trailer header")
            }
        }
    }

    private static func isValidHTTPToken(_ s: String) -> Bool {
        guard !s.isEmpty else { return false }
        for b in s.utf8 {
            switch b {
            case 0x30...0x39, // 0-9
                 0x41...0x5A, // A-Z
                 0x61...0x7A, // a-z
                 0x21, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2A, 0x2B,
                 0x2D, 0x2E, 0x5E, 0x5F, 0x60, 0x7C, 0x7E:
                continue
            default:
                return false
            }
        }
        return true
    }

    private static func isValidHeaderValue(_ s: String) -> Bool {
        for b in s.utf8 {
            // Allow HTAB (0x09), visible ASCII (0x20...0x7E), and obs-text/UTF-8 (>= 0x80).
            // Reject NUL (0x00), LF (0x0A), CR (0x0D), other C0 controls, and DEL (0x7F).
            if b == 0x09 || (b >= 0x20 && b <= 0x7E) || b >= 0x80 {
                continue
            }
            return false
        }
        return true
    }

    private static func containsBareLineBreakOrNUL(_ s: String) -> Bool {
        s.utf8.contains { $0 == 0x00 || $0 == 0x0A || $0 == 0x0D }
    }

    private static func trimHTTPOWS(_ s: String) -> String {
        var start = s.startIndex
        var end = s.endIndex
        while start < end && (s[start] == " " || s[start] == "\t") {
            start = s.index(after: start)
        }
        while end > start {
            let prev = s.index(before: end)
            if s[prev] == " " || s[prev] == "\t" {
                end = prev
            } else {
                break
            }
        }
        return String(s[start..<end])
    }

    private static func isASCIIHexDigit(_ b: UInt8) -> Bool {
        (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x46) || (b >= 0x61 && b <= 0x66)
    }

    private static func reasonPhrase(for statusCode: Int) -> String {
        switch statusCode {
        case 100: return "Continue"
        case 200: return "OK"
        case 201: return "Created"
        case 202: return "Accepted"
        case 204: return "No Content"
        case 301: return "Moved Permanently"
        case 302: return "Found"
        case 303: return "See Other"
        case 304: return "Not Modified"
        case 307: return "Temporary Redirect"
        case 308: return "Permanent Redirect"
        case 400: return "Bad Request"
        case 401: return "Unauthorized"
        case 403: return "Forbidden"
        case 404: return "Not Found"
        case 408: return "Request Timeout"
        case 409: return "Conflict"
        case 500: return "Internal Server Error"
        case 502: return "Bad Gateway"
        case 503: return "Service Unavailable"
        default: return "OK"
        }
    }
}
