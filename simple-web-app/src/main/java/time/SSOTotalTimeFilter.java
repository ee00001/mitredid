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
import javax.servlet.http.HttpSession;

import java.io.IOException;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class SSOTotalTimeFilter implements Filter{

    private static final Logger logger =
            LoggerFactory.getLogger(SSOTotalTimeFilter.class);

    private static final String ATTR_SSO_START_NS = "rp_sso_start_ns";

    public void init(FilterConfig filterConfig) throws ServletException {
        logger.info("== SSOTotalTimeFilter init ==");
    }

    @Override
    public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain)
            throws IOException, ServletException {

        HttpServletRequest  request  = (HttpServletRequest)  req;
        HttpServletResponse response = (HttpServletResponse) res;

        String uri  = request.getRequestURI();
        String code = request.getParameter("code");

        // 只关心 /openid_connect_login 这个入口
        if (!uri.endsWith("/openid_connect_login")) {
            chain.doFilter(request, response);
            return;
        }

        // SSO 登录起点
        if (code == null) {
            HttpSession session = request.getSession(true);
            long startNs = System.nanoTime();
            session.setAttribute(ATTR_SSO_START_NS, startNs);

            String sid = (session != null) ? session.getId() : "no-session";
            // logger.info("RP_SSO_START sid={} uri={} startNs={}", sid, uri, startNs);

            // 正常继续走原来的流程（跳转到 IdP 授权页等）
            chain.doFilter(request, response);
            return;
        }

        HttpSession session = request.getSession(false);
        long startNs = (session != null)
                ? (Long) session.getAttribute(ATTR_SSO_START_NS)
                : null;


        String sidForLog = (session != null) ? session.getId() : "no-session";
        String uriForLog   = uri;
        String codeForLog  = code;

        HttpServletResponseWrapper wrapped = new HttpServletResponseWrapper(response) {
            @Override
            public void sendRedirect(String location) throws IOException {
                long endNs = System.nanoTime();
                long ms    = (endNs - startNs) / 1_000_000;

                String sid = (request.getSession(false) != null)
                        ? request.getSession(false).getId()
                        : "no-session";

                logger.info(
                        "RP_TOKEN_VALIDATION_TIME ms={} sid={} uri={} code={} redirectTo={}",
                        ms, sid, uri, code, location
                );

                super.sendRedirect(location);
            }
        };

        chain.doFilter(request, wrapped);
    }


    public void destroy() {
        // no-op
    }
}