package dev.apisentry;

import java.net.URI;
import java.util.Locale;

final class Origin {
    static String parse(String input) {
        try {
            URI u = URI.create(input);
            String host = u.getHost().toLowerCase(Locale.ROOT);
            if (!input.matches("https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?")
                    || !host.contains(".") || host.startsWith("127.") || host.equals("0.0.0.0")
                    || host.endsWith(".localhost") || host.endsWith(".") || u.getPort() == 0
                    || u.getPort() > 65535) return null;
            return "https://" + host + (u.getPort() == -1 || u.getPort() == 443 ? "" : ":" + u.getPort());
        } catch (RuntimeException e) { return null; }
    }
    static boolean permits(String base, String url) {
        try {
            URI u = URI.create(url);
            return base != null && u.getRawUserInfo() == null && base.equals(parse(u.getScheme()+"://"+u.getRawAuthority()));
        } catch (RuntimeException e) { return false; }
    }
}
