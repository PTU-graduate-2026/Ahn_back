package com.safelink.backend.controller;
import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.entity.Member;
import com.safelink.backend.service.MemberService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;
import java.util.Map;
// 프론트에서 요청할때(로직 회원가입이나 로그인같은) 그걸 누가 받을지 정해주는 곳
//@는 어노테이션이라 부르고 서버는 logincontroller이런걸 보는게 아니라 어노테이션을 보고 읽는다
// 여기는 주소요청을 받는 그리고 그걸 서비스에 넘겨(입구임)
@CrossOrigin(origins = "*", allowedHeaders = "*") //기존 주소 @CrossOrigin(origins = "https://zerocheck-sbom.store")
@RestController
@RequestMapping("/api") //자 RequestMapping이 머냐 프론트주소중에 이제 대문 느낌 첫주소?를 APi로 해라
public class LoginController {

    @Autowired // 이 어노는 memberservice라는 걸 불러오겠다는것
    private MemberService memberService;


    @PostMapping("/signup") //여긴 이제 Post는 세부주소 api로 들어가서 또 특정 signup주소로 가라
    public ApiResponse signup(@RequestBody Member member) { //엔티티 멤버에 있는걸 가져와서 쓰겠다
        return memberService.signUp(member);
    } //
    //@RequestBody 이 어노는 프론트에서 axios로 보낸 데이터(json)을 가져오는 장치 그리고 여기서 member로 엔티티 가져오기
    // 2. 로그인 및 잠금 로직 기능 (새로 추가!)
    @PostMapping("/login") // post 방식은 노출되면 안돼서 씀 그리고 api주소로 통과후 login으로 들어가야 로그인기능가능
    public ApiResponse login(@RequestBody Map<String, String> loginData) { //회원가입할때 apiresponse에 담긴거 쓰고
        String id = loginData.get("membId");
        String pwd = loginData.get("membPwd"); // 그 프론트에서 가져온 데이터가 이제 member

        return memberService.login(id, pwd); //이제 프론트에서 데이터 가져왔으니까 이거 가지고 memberservice에서 처리요청
    }
}
//@RequestMapping("/api") // 이컨트롤러에 대문은 api주소이다
//@PostMapping("/signup") //post는 데이터 보낼때 회원가입같은건 이제 보내야 하니까 로그인이나 게시글 작성이나
//@GetMapping("/list") 이런 get 붙은거는 이제 데이터를 가져다쓸때 리스트 조회나 게시글 보는등
// 그래서 post나 get은 상황에 맞춰 선택하면 된다