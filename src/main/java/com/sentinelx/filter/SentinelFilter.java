package com.sentinelx.filter;

import com.sentinelx.service.ActionService;
import com.sentinelx.service.DetectionService;
import jakarta.servlet.*;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.logging.Logger;
import java.util.regex.Pattern;

@Component
@Order(1)
public class SentinelFilter implements Filter {

    private static final Logger log = Logger.getLogger(SentinelFilter.class.getName());

    private final ActionService actionService;
    private final DetectionService detectionService;

    public SentinelFilter(ActionService actionService, DetectionService detectionService) {
        this.actionService = actionService;
        this.detectionService = detectionService;
    }

    private static final Pattern SQL_PATTERN = Pattern.compile(
        "(?i)(union.*select|select.*from|insert.*into|drop.*table|" +
        "delete.*from|update.*set|exec\\s*\\(|xp_cmdshell|" +
        "or\\s+1\\s*=\\s*1|and\\s+1\\s*=\\s*1|'\\s*or\\s*')",
        Pattern.CASE_INSENSITIVE
    );

    private static final Pattern XSS_PATTERN = Pattern.compile(
        "(?i)(<script[^>]*>|</script>|javascript:|vbscript:|" +
        "onerror\\s*=|onload\\s*=|onclick\\s*=|eval\\s*\\(|" +
        "document\\.cookie|window\\.location|<iframe)",
        Pattern.CASE_INSENSITIVE
    );

    private static final Pattern PATH_TRAVERSAL = Pattern.compile(
        "(\\.\\./|\\.\\.\\\\|%2e%2e%2f|%2e%2e/|\\.%2e/|%252e%252e)",
        Pattern.CASE_INSENSITIVE
    );

    private static final String[] BAD_USER_AGENTS = {
        "sqlmap", "nikto", "masscan", "nmap", "dirbuster",
        "hydra", "burpsuite", "acunetix", "nessus", "openvas"
    };

    @Override
    public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain)
            throws IOException, ServletException {

        HttpServletRequest request = (HttpServletRequest) req;
        HttpServletResponse response = (HttpServletResponse) res;

        String ip = getClientIp(request);
        String userAgent = request.getHeader("User-Agent");
        String uri = request.getRequestURI();

        if (actionService.isBlocked(ip)) {
            log.warning("[SENTINEL] Blocked IP attempted access: " + ip);
            response.sendError(403, "Your IP has been blocked by SentinelX.");
            return;
        }

        if (userAgent != null && isKnownScanner(userAgent.toLowerCase())) {
            log.warning("[SENTINEL] Scanner detected from " + ip + ": " + userAgent);
            actionService.blockIp(ip, "SCANNER");
            response.sendError(403, "Access denied.");
            return;
        }

        String injectionHit = scanForInjection(request, uri);
        if (injectionHit != null) {
            log.warning("[SENTINEL] " + injectionHit + " attempt from " + ip + ": " + uri);
            actionService.respond("unknown", ip,
                new DetectionService.DetectionResult(injectionHit, 85, false, true));
            response.sendError(403, "Request blocked by SentinelX: " + injectionHit);
            return;
        }

        detectionService.incrementRequestCount(ip);
        chain.doFilter(req, res);
    }

    private String scanForInjection(HttpServletRequest request, String uri) {
        if (PATH_TRAVERSAL.matcher(uri).find()) return "PATH_TRAVERSAL";
        for (var paramEntry : request.getParameterMap().entrySet()) {
            for (String value : paramEntry.getValue()) {
                if (SQL_PATTERN.matcher(value).find()) return "INJECTION";
                if (XSS_PATTERN.matcher(value).find())  return "INJECTION";
                if (PATH_TRAVERSAL.matcher(value).find()) return "PATH_TRAVERSAL";
            }
        }
        return null;
    }

    private boolean isKnownScanner(String ua) {
        for (String bad : BAD_USER_AGENTS) {
            if (ua.contains(bad)) return true;
        }
        return false;
    }

    private String getClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return forwarded.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }
}
