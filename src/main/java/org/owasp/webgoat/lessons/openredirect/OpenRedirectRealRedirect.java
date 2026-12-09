package org.owasp.webgoat.lessons.openredirect;

import java.util.List;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.ModelAndView;

@Controller
public class OpenRedirectRealRedirect {

  // Only these destinations are allowed (allow-list)
  private static final List<String> ALLOWED_REDIRECTS = List.of("/start.mvc");

  @GetMapping("/OpenRedirect/realRedirect")
  public ModelAndView real(@RequestParam("url") String url) {
    // Fixed: only redirect to known, trusted destinations
    if (ALLOWED_REDIRECTS.contains(url)) {
      return new ModelAndView("redirect:" + url);
    }
    // Anything else goes to a safe default page
    return new ModelAndView("redirect:/start.mvc");
  }
}