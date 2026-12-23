package time;

import java.io.IOException;

import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class IdPTokenProcessFilter implements Filter {

	private static final Logger logger = LoggerFactory.getLogger(IdPTokenProcessFilter.class);

	@Override
	public void init(FilterConfig filterConfig) throws ServletException {
		// no-op
	}

	@Override
	public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain)
		throws IOException, ServletException {

		HttpServletRequest  request  = (HttpServletRequest) req;
		HttpServletResponse response = (HttpServletResponse) res;

		String servletPath = request.getServletPath();
		if (!"/token".equals(servletPath)) {
			chain.doFilter(request, response);
			return;
		}

		if (!"POST".equalsIgnoreCase(request.getMethod())) {
			chain.doFilter(request, response);
			return;
		}

		String grantType = request.getParameter("grant_type");
		if (grantType != null && !"authorization_code".equals(grantType)) {
			chain.doFilter(request, response);
			return;
		}

		long startNs = System.nanoTime();

		try {
			chain.doFilter(request, response);
		} finally {
			long endNs = System.nanoTime();
			long ms    = (endNs - startNs) / 1_000_000L;

			logger.info("IDP_PHASE2_TOKEN_TIME ms={} grant_type={}",
				ms, grantType);
		}
	}



	@Override
	public void destroy() {
		// no-op
	}

}
