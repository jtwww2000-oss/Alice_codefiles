`timescale 1ns / 1ps
module keygen_sign_wrapper(
    input  wire         clk,
    input  wire         rst_n,
    
    // 控制与输入接口
    input  wire         start,
    input  wire [255:0] seed,
    input  wire [255:0] message,
    output reg          busy,
    output reg          done,

    // 公钥(PK)流式输出接口
    output wire         pk_valid,
    output wire [8:0]   pk_addr,
    output wire [31:0]  pk_data,

    // 私钥(SK)流式输出接口 (供外部录制)
    output wire         sk_valid,
    output wire [9:0]   sk_addr,
    output wire [31:0]  sk_data,

    // 签名(SIG)流式输出接口
    output wire         sig_valid,
    output wire [9:0]   sig_addr,
    output wire [31:0]  sig_data
);

    // ===================================================
    // 内部 SK RAM：用于暂存 KeyGen 生成的 SK，供 Sign 读取
    // ===================================================
    (* ram_style = "block" *) reg [31:0] sk_ram [0:1023];
    wire [9:0] core_sk_rd_addr;
    reg  [31:0] core_sk_rd_data;

    reg [2:0] state; // 提前声明 state，防止后面判断报错
    localparam S_IDLE = 0, S_KG_RUN = 1, S_SIGN_PREP = 2, S_SIGN_RUN = 3, S_DONE = 4;

    always @(posedge clk) begin
        if ((sk_valid) && (state == S_KG_RUN)) begin
            sk_ram[sk_addr] <= sk_data;
        end
    end

    always @(posedge clk) begin
        core_sk_rd_data <= sk_ram[core_sk_rd_addr];
    end

    // ===================================================
    // 实例化 KeyGen
    // ===================================================
    reg  kg_start;
    wire kg_done;
    
    KeyGen u_KeyGen (
        .clk(clk), .rst_n(rst_n), .start(kg_start), .seed(seed),
        .done(kg_done), .busy(),
        .pk_valid(pk_valid), .pk_addr(pk_addr), .pk(pk_data),
        .sk_valid(sk_valid), .sk_addr(sk_addr), .sk(sk_data) // sk信号直通外部
    );

    // ===================================================
    // 实例化 Sign (加入独立复位逻辑)
    // ===================================================
    reg  sign_start;
    wire sign_done;
    
    // ★ 核心修改：签名模块独立复位寄存器
    reg  sign_rst_n_reg;
    wire sign_rst_n_actual = rst_n & sign_rst_n_reg;
    
    dilithium_sign_core u_Sign (
        .clk(clk), .rst_n(sign_rst_n_actual), 
        .start(sign_start), .M(message),
        .sk_addr(core_sk_rd_addr), .sk(core_sk_rd_data),
        .done(sign_done),
        .sig_valid(sig_valid), .sig_addr(sig_addr), .sig_data(sig_data)
    );

    // ===================================================
    // 内部控制状态机 (自动衔接 KeyGen 和 Sign)
    // ===================================================
    reg [3:0] prep_delay;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state <= S_IDLE;
            kg_start <= 0;
            sign_start <= 0;
            busy <= 0;
            done <= 0;
            sign_rst_n_reg <= 0; // 默认拉低签名模块复位
            prep_delay <= 0;
        end else begin
            kg_start <= 0;
            sign_start <= 0;
            
            case (state)
                S_IDLE: begin
                    sign_rst_n_reg <= 0; // 空闲或 KeyGen 时，按住 Sign 复位
                    if (start) begin
                        done <= 0;
                        kg_start <= 1;
                        busy <= 1;
                        state <= S_KG_RUN;
                    end
                end
                
                S_KG_RUN: begin
                    if (kg_done) begin
                        sign_rst_n_reg <= 1; // ★ 释放签名模块的复位
                        prep_delay <= 0;
                        state <= S_SIGN_PREP;
                    end
                end
                
                // ★ 留出 10 个周期，让 Sign 内部状态机在脱离复位后完全稳定
                S_SIGN_PREP: begin
                    if (prep_delay == 4'd10) begin
                        sign_start <= 1;
                        state <= S_SIGN_RUN;
                    end else begin
                        prep_delay <= prep_delay + 1;
                    end
                end
                
                S_SIGN_RUN: begin
                    if (sign_done) begin
                        state <= S_DONE;
                    end
                end
                
                S_DONE: begin
                    done <= 1;
                    busy <= 0;
                    state <= S_IDLE;
                end
            endcase
        end
    end
endmodule