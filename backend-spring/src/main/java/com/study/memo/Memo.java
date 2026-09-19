package com.study.memo;

import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;

// 엔티티 = 테이블 하나라고 이해함
@Entity
public class Memo {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String title;
    private String content;

    // JPA 는 기본 생성자가 꼭 필요함 (처음에 이거 빼먹어서 에러 남)
    protected Memo() {}

    public Memo(String title, String content) {
        this.title = title;
        this.content = content;
    }

    // TODO: lombok 쓰면 getter 안 써도 된다던데 나중에 해보기
    public Long getId() { return id; }
    public String getTitle() { return title; }
    public String getContent() { return content; }

    public void setTitle(String title) { this.title = title; }
    public void setContent(String content) { this.content = content; }
}
