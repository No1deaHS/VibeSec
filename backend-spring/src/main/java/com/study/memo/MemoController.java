package com.study.memo;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/memos")
@CrossOrigin(origins = "*") // 테스트용이라 전부 허용. 실제로는 이러면 안 됨
public class MemoController {

    private final MemoRepository repository;

    // 생성자 주입 (@Autowired 안 써도 된다고 함)
    public MemoController(MemoRepository repository) {
        this.repository = repository;
        // 서버 켤 때 샘플 데이터 넣어봄
        repository.save(new Memo("첫 메모", "Spring Boot 켜졌다!"));
        repository.save(new Memo("두번째 메모", "JPA 신기하다"));
    }

    @GetMapping
    public List<Memo> list() {
        return repository.findAll();
    }

    @GetMapping("/{id}")
    public ResponseEntity<Memo> get(@PathVariable Long id) {
        return repository.findById(id)
                .map(ResponseEntity::ok)
                .orElse(ResponseEntity.notFound().build());
    }

    @PostMapping
    public Memo create(@RequestBody Memo memo) {
        // TODO: 엔티티 말고 DTO 로 받기
        return repository.save(new Memo(memo.getTitle(), memo.getContent()));
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable Long id) {
        if (!repository.existsById(id)) {
            return ResponseEntity.notFound().build();
        }
        repository.deleteById(id);
        return ResponseEntity.noContent().build();
    }

    // PUT (수정) 은 아직 안 만듦
}
