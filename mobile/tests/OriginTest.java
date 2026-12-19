package dev.apisentry;
public class OriginTest {
    public static void main(String[] args) {
        String base = "https://studio.example.com";
        if(!base.equals(Origin.parse(base+":443"))) throw new AssertionError();
        if(!Origin.permits(base,base+"/snapshot")) throw new AssertionError();
        for(String url:new String[]{"http://studio.example.com","https://studio.example.com.evil.test","https://studio.example.com:444","file:///demo.html","https://name@studio.example.com","https://studio.example.com@evil.test"}) {
            if(Origin.permits(base,url)) throw new AssertionError(url);
        }
        for(String input:new String[]{"http://studio.example.com","https://localhost","https://127.0.0.1","https://example.com:70000","https://example.com?key=fixture","https://example.com/path","https://example.com#fixture","javascript:alert(1)"}) {
            if(Origin.parse(input)!=null) throw new AssertionError(input);
        }
        System.out.println("16 origin checks passed");
    }
}
