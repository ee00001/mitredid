package time;

import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpServletResponseWrapper;
import java.io.IOException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class RPLoginRequestTimeFilter implements Filter {

    private static  final Logger logger = LoggerFactory.getLogger(RPLoginRequestTimeFilter.class);

    @Override
    public void init(FilterConfig filterConfig) throws ServletException {
    }

    @Override
    public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain)
            throws IOException, ServletException {

        HttpServletRequest  request  = (HttpServletRequest)  req;
        HttpServletResponse response = (HttpServletResponse) res;

        final String uri  = request.getRequestURI();
        final String code = request.getParameter("code");

        // 只关注「第一次发起登录」的请求：/openid_connect_login 且没有 code
        if (!uri.endsWith("/openid_connect_login") || code != null) {
            chain.doFilter(request, response);
            return;
        }

        // logger.info("RPLoginRequestTimeFilter doFilter uri={}", request.getRequestURI());

        long start = System.nanoTime();

        HttpServletResponseWrapper wrapped = new HttpServletResponseWrapper(response) {
            @Override
            public void sendRedirect(String location) throws IOException {
                if (location.contains("/openid-connect-server-webapp/authorize")) {
                    long endNs = System.nanoTime();
                    long ms = (endNs - start) / 1_000_000;

                    // 可以带上 sessionId / state 方便后面对齐
                    String sid   = request.getSession(false) != null
                            ? request.getSession(false).getId()
                            : "no-session";

                    logger.info(
                            "RP_LOGIN_REQUEST_TIME ms={} sid={} uri={} redirectTo={}",
                            ms, sid, uri, location
                    );
                }
                super.sendRedirect(location);
            }
        };

        chain.doFilter(request, wrapped);
    }

    @Override
    public void destroy() {
        // no-op
    }
}