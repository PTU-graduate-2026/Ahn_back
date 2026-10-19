package com.safelink.backend.service;

import com.safelink.backend.Repository.SbomComponentRepository;
import com.safelink.backend.Repository.SbomFileRepository;
import com.safelink.backend.Repository.ScanResultRepository;
import com.safelink.backend.dto.ApiResponse;
import com.safelink.backend.entity.SbomFile;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

// 분석 히스토리에서 파일 하나 삭제: 본인 파일인지 확인 후 취약점 결과/구성요소/파일 정보와 업로드 원본을 지운다.
// (MemberWithdrawService의 파일 삭제 순서와 같은 방식)
@Service
public class SbomFileDeleteService {

    @Autowired
    private SbomFileService sbomFileService;

    @Autowired
    private SbomFileRepository sbomFileRepository;

    @Autowired
    private ScanResultRepository scanResultRepository;

    @Autowired
    private SbomComponentRepository sbomComponentRepository;

    @Transactional
    public ApiResponse deleteFile(Long fileSeq, Long requesterMembSeq) {
        // 없는 파일/남의 파일이면 다른 조회 API와 똑같이 FileAccessDeniedException
        SbomFile file = sbomFileService.requireOwnedFile(fileSeq, requesterMembSeq);

        // 분석 중에 지우면 백그라운드 분석이 끝나면서 이미 지운 fileSeq로 결과/구성요소를 다시 저장해
        // 주인 없는 데이터가 남는다. 그래서 분석이 끝난(DONE/FAILED) 파일만 삭제를 허용한다.
        if ("ANALYZING".equalsIgnoreCase(file.getStatus())) {
            return new ApiResponse(false, "분석 중인 파일은 삭제할 수 없습니다. 분석이 끝난 뒤 다시 시도해주세요.");
        }

        // 1) DB: 취약점 결과 → 구성요소 → 파일 순서로 삭제 (한 트랜잭션이라 중간에 실패하면 전부 되돌아감)
        List<Long> fileSeqs = List.of(fileSeq);
        scanResultRepository.deleteByFileSeqIn(fileSeqs);
        sbomComponentRepository.deleteByFileSeqIn(fileSeqs);
        sbomFileRepository.delete(file);

        // 2) 디스크의 업로드 원본은 DB 삭제가 확정(커밋)된 뒤에 지운다.
        //    먼저 지웠다가 DB 삭제가 롤백되면 "DB엔 있는데 파일은 없는" 상태가 되기 때문.
        deleteFileAfterCommit(file.getFilePath());

        Map<String, Object> data = new HashMap<>();
        data.put("fileSeq", fileSeq);
        return new ApiResponse(true, "분석 기록을 삭제했습니다.", data);
    }

    private void deleteFileAfterCommit(String path) {
        if (path == null || path.isBlank()) {
            return;
        }
        if (!TransactionSynchronizationManager.isSynchronizationActive()) {
            // 트랜잭션 밖에서 호출된 경우(단위 테스트 등)는 바로 지운다.
            deleteQuietly(path);
            return;
        }
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCommit() {
                deleteQuietly(path);
            }
        });
    }

    private void deleteQuietly(String path) {
        try {
            Files.deleteIfExists(Path.of(path));
        } catch (IOException e) {
            // 파일 삭제 실패는 기록 삭제 자체를 막지 않는다 (DB에서는 이미 지워짐). 로그만 남긴다.
            System.err.println("[file-delete] 업로드 파일 삭제 실패: " + path + " - " + e.getMessage());
        }
    }
}
