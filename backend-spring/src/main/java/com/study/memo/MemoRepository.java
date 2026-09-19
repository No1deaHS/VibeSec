package com.study.memo;

import org.springframework.data.jpa.repository.JpaRepository;

// 인터페이스만 만들었는데 save/findAll 이 그냥 됨... 신기함
public interface MemoRepository extends JpaRepository<Memo, Long> {

    // 메서드 이름만으로 쿼리가 만들어진다고 함. 아직 안 써봄
    // List<Memo> findByTitleContaining(String keyword);
}
